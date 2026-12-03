//! Group lists and protocol settings as capability findings.
use crate::lang::{Arg, SourceFacts};
use crate::model::{CapabilityValue, Evidence, Finding, Kind, Observer, PathClass, Primitive};
use crate::ontology::{Ontology, Policy};
use crate::rules::Lang;
use crate::scan::screen::use_kind;

pub const GO_GROUP_FIELDS: &[&str] = &["crypto/tls.Config.CurvePreferences"];

/// A TLS listener's settings: the `handshake` witness and a TLS probe see what it negotiates.
pub(super) const TLS_LISTENER: &[Observer] = &[Observer::Handshake, Observer::TlsProbe];
/// An sshd's settings: only an SSH probe sees them.
pub(super) const SSH_SERVER: &[Observer] = &[Observer::SshProbe];
/// A source list sets up a client or a listener: the reader cannot tell which, the asset's owner
/// says so (a `client` witness), so every observer that could see it is named.
const SOURCE_LIST: &[Observer] = &[Observer::Handshake, Observer::TlsProbe, Observer::Client];

/// `PqOn` when the first group counts as PQC, `PqAvailable` when a later one does. A name that
/// is not a literal (empty, or a `$` or `{` variable) makes the whole list `Unknown`.
pub fn value_of_list(
    groups: &[&str],
    ont: &Ontology,
    policy: &Policy,
    min_category: u8,
) -> CapabilityValue {
    if groups.is_empty()
        || groups
            .iter()
            .any(|g| g.is_empty() || g.contains(['$', '{']))
    {
        return CapabilityValue::Unknown;
    }
    match groups
        .iter()
        .position(|g| ont.counts_as_pqc(g, policy, min_category))
    {
        Some(0) => CapabilityValue::PqOn,
        Some(_) => CapabilityValue::PqAvailable,
        None => CapabilityValue::ClassicalOnly,
    }
}

/// Where a setting was read: the fields every finding of that setting shares.
pub(super) struct At<'a> {
    pub path: &'a str,
    pub line: u32,
    pub function: Option<String>,
    pub evidence: Evidence,
    pub observers: &'a [Observer],
}

/// A capability finding; `matched` is the setting's name, `source` the list as written.
pub(super) fn capability(
    at: &At,
    rule: &str,
    matched: &str,
    value: CapabilityValue,
    source: &str,
) -> Finding {
    Finding {
        id: String::new(),
        kind: Kind::Capability,
        rule: rule.to_string(),
        algorithm: None,
        algorithms: vec![],
        primitive: if rule == "tls-protocols" {
            Primitive::Protocol
        } else {
            Primitive::KeyEstablishment
        },
        key_size: None,
        category: None,
        capability: Some(value),
        capability_source: Some(source.to_string()),
        long_lived: false,
        path: at.path.to_string(),
        line: at.line,
        function: at.function.clone(),
        matched: matched.to_string(),
        evidence: at.evidence.clone(),
        path_class: PathClass::Product,
        asset: None,
        dimension: None,
        tier: None,
        stage: None,
        labels: vec![],
        observers: at.observers.to_vec(),
    }
}

/// One capability finding for the list, then one PQC use per PQC group in it.
pub(super) fn list_findings(
    at: &At,
    rule: &str,
    matched: &str,
    groups: &[&str],
    source: &str,
    (ont, policy, min_category): (&Ontology, &Policy, u8),
) -> Vec<Finding> {
    let value = value_of_list(groups, ont, policy, min_category);
    let cap = capability(at, rule, matched, value, source);
    let pqc = groups
        .iter()
        .filter_map(|g| ont.algorithm(g))
        .filter(|a| use_kind(a) == Some(Kind::PqcUse))
        .map(|a| Finding {
            kind: Kind::PqcUse,
            algorithm: Some(a.name.clone()),
            primitive: a.primitive.clone(),
            category: a.category,
            capability: None,
            capability_source: None,
            matched: a.name.clone(),
            ..cap.clone()
        })
        .collect::<Vec<_>>();
    std::iter::once(cap).chain(pqc).collect()
}

/// A Go `tls.Name` constant without its package; "" for anything the tool cannot read.
fn go_name(a: &Arg) -> &str {
    match a {
        Arg::Name(n) => n.strip_prefix("crypto/tls.").unwrap_or(""),
        _ => "",
    }
}

/// The Node calls whose options object takes `ecdhCurve` and `maxVersion` (the `tls`, `https` and
/// `http2` modules, https://nodejs.org/api/tls.html#tlscreatesecurecontextoptions); a method on
/// an object of unknown type is written `?.name`. Options of any other call are not TLS settings.
pub(crate) const NODE_TLS_CALLS: &[&str] = &[
    "tls.createSecureContext",
    "tls.createServer",
    "tls.connect",
    "tls.Server",
    "tls.TLSSocket",
    "https.createServer",
    "https.request",
    "https.get",
    "https.Agent",
    "http2.createSecureServer",
    "http2.connect",
    "?.setSecureContext",
];

/// The OpenSSL calls that take a group list as argument 1
/// (https://docs.openssl.org/3.5/man3/SSL_CTX_set1_curves/).
pub const C_GROUP_CALLS: &[&str] = &[
    "SSL_CTX_set1_groups_list",
    "SSL_set1_groups_list",
    "SSL_CTX_set1_curves_list",
    "SSL_set1_curves_list",
];

/// The group names of an OpenSSL 3.5 group list: `:` and `/` separate names, a `*` prefix is
/// dropped. `DEFAULT` and a `-` removal depend on the linked library's default list, so they are
/// read as "" (the list is unknown). A `?` group is skipped by a library that lacks it: when every
/// PQC group of the list is a `?` group, they are read as "" too, so the list is never pq-on.
fn openssl_groups<'a>(list: &'a str, (ont, policy, min): (&Ontology, &Policy, u8)) -> Vec<&'a str> {
    let parts: Vec<(&str, bool)> = list
        .split([':', '/'])
        .map(|g| g.trim().trim_start_matches('*'))
        .map(|g| match g.strip_prefix('?') {
            Some(g) => (g.trim_start_matches('*'), true),
            None => (g, false),
        })
        .map(|(g, opt)| {
            if g == "DEFAULT" || g.starts_with('-') {
                ("", false)
            } else {
                (g, opt)
            }
        })
        .collect();
    let pqc = |g: &str| ont.counts_as_pqc(g, policy, min);
    let firm_pqc = parts.iter().any(|(g, opt)| !opt && pqc(g));
    parts
        .into_iter()
        .map(|(g, opt)| if opt && !firm_pqc && pqc(g) { "" } else { g })
        .collect()
}

/// Go `CurvePreferences` and `MaxVersion`, Node `ecdhCurve`, Python `set_ecdh_curve`, OpenSSL group lists.
pub fn source_group_findings(
    path: &str,
    lang: Lang,
    facts: &SourceFacts,
    ont: &Ontology,
    policy: &Policy,
    min_category: u8,
) -> Vec<Finding> {
    let o = (ont, policy, min_category);
    let at = |line, function: &Option<String>| At {
        path,
        line,
        function: function.clone(),
        evidence: Evidence::Source,
        observers: SOURCE_LIST,
    };
    let mut out = vec![];
    match lang {
        Lang::Go => {
            for f in &facts.fields {
                let at = at(f.line, &f.function);
                if GO_GROUP_FIELDS.contains(&f.name.as_str()) {
                    let groups: Vec<&str> = match &f.value {
                        Arg::List(l) => l.iter().map(go_name).collect(),
                        _ => vec![""],
                    };
                    let source = groups.join(", ");
                    out.extend(list_findings(
                        &at,
                        "tls-groups",
                        "CurvePreferences",
                        &groups,
                        &source,
                        o,
                    ));
                } else if f.name == "crypto/tls.Config.MaxVersion" {
                    let v = go_name(&f.value);
                    let value = match v {
                        "VersionTLS13" => continue,
                        "VersionSSL30" | "VersionTLS10" | "VersionTLS11" | "VersionTLS12" => {
                            CapabilityValue::ClassicalOnly
                        }
                        _ => CapabilityValue::Unknown,
                    };
                    out.push(capability(&at, "tls-protocols", "MaxVersion", value, v));
                }
            }
        }
        Lang::JavaScript | Lang::TypeScript => {
            for u in facts
                .uses
                .iter()
                .filter(|u| NODE_TLS_CALLS.contains(&u.symbol.as_str()))
            {
                let objects = u.args.iter().filter_map(|a| match a {
                    Arg::Obj(kv) => Some(kv),
                    _ => None,
                });
                for (k, v) in objects.flatten() {
                    let s = match v {
                        Arg::Str(s) => s.as_str(),
                        _ => "",
                    };
                    if k == "maxVersion" {
                        let value = match s {
                            "TLSv1.3" => continue,
                            "TLSv1" | "TLSv1.1" | "TLSv1.2" => CapabilityValue::ClassicalOnly,
                            _ => CapabilityValue::Unknown,
                        };
                        let at = at(u.line, &u.function);
                        out.push(capability(&at, "tls-protocols", "maxVersion", value, s));
                        continue;
                    }
                    if k != "ecdhCurve" || s == "auto" {
                        continue; // `auto` is the library default, not a list
                    }
                    let groups: Vec<&str> = s.split(':').collect();
                    out.extend(list_findings(
                        &at(u.line, &u.function),
                        "tls-groups",
                        "ecdhCurve",
                        &groups,
                        s,
                        o,
                    ));
                }
            }
        }
        Lang::Python => {
            for u in facts
                .uses
                .iter()
                .filter(|u| u.symbol.ends_with(".set_ecdh_curve"))
            {
                let s = match u.args.first() {
                    Some(Arg::Str(s)) => s.as_str(),
                    _ => "",
                };
                out.extend(list_findings(
                    &at(u.line, &u.function),
                    "tls-groups",
                    "set_ecdh_curve",
                    &[s],
                    s,
                    o,
                ));
            }
        }
        Lang::C | Lang::Cpp => {
            for u in facts
                .uses
                .iter()
                .filter(|u| C_GROUP_CALLS.contains(&u.symbol.as_str()))
            {
                let s = match u.args.get(1) {
                    Some(Arg::Str(s)) => s.as_str(),
                    _ => "",
                };
                // Constraints ruling 4: a group list is seen by the handshake witness and a TLS probe.
                let at = At {
                    observers: TLS_LISTENER,
                    ..at(u.line, &u.function)
                };
                out.extend(list_findings(
                    &at,
                    "tls-groups",
                    &u.symbol,
                    &openssl_groups(s, o),
                    s,
                    o,
                ));
            }
        }
        Lang::Rust | Lang::Java | Lang::CSharp => {}
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lang::extract;
    use crate::model::{Evidence, Kind};

    #[test]
    fn value_of_a_list() {
        let o = Ontology::embedded();
        let nist = o.policy("nist").unwrap();
        let cnsa = o.policy("cnsa-2.0").unwrap();
        use CapabilityValue::*;
        assert_eq!(
            value_of_list(&["X25519MLKEM768", "X25519"], &o, nist, 1),
            PqOn
        );
        assert_eq!(
            value_of_list(&["X25519", "X25519MLKEM768"], &o, nist, 1),
            PqAvailable
        ); // the PQC group is not first
        assert_eq!(
            value_of_list(&["X25519", "prime256v1"], &o, nist, 1),
            ClassicalOnly
        );
        assert_eq!(
            value_of_list(&["X25519MLKEM768", "X25519"], &o, cnsa, 5),
            ClassicalOnly
        ); // below the minimum category
        assert_eq!(value_of_list(&["MLKEM1024"], &o, cnsa, 5), PqOn);
        assert_eq!(value_of_list(&[], &o, nist, 1), Unknown);
        assert_eq!(value_of_list(&["$curves"], &o, nist, 1), Unknown); // a name the tool cannot read
    }

    fn run(lang: Lang, src: &str) -> Vec<Finding> {
        let o = Ontology::embedded();
        let facts = extract(lang, src.as_bytes());
        source_group_findings("a", lang, &facts, &o, o.policy("nist").unwrap(), 1)
    }

    #[test]
    fn go_source() {
        let f = run(
            Lang::Go,
            "package k\nimport \"crypto/tls\"\nfunc s() { _ = tls.Config{CurvePreferences: []tls.CurveID{tls.X25519}} }",
        );
        assert_eq!(f.len(), 1, "{f:?}");
        assert_eq!(f[0].kind, Kind::Capability);
        assert_eq!(f[0].capability, Some(CapabilityValue::ClassicalOnly));
        assert_eq!(
            (f[0].rule.as_str(), f[0].evidence.clone()),
            ("tls-groups", Evidence::Source)
        );
        assert_eq!(f[0].matched, "CurvePreferences");
        assert_eq!(f[0].function.as_deref(), Some("s"));
        // A tls.Config may be a client's or a server's: the asset's owner says which.
        assert_eq!(
            f[0].observers,
            [Observer::Handshake, Observer::TlsProbe, Observer::Client]
        );
        let f = run(
            Lang::Go,
            "package k\nimport \"crypto/tls\"\nvar c = tls.Config{MaxVersion: tls.VersionTLS12}",
        );
        assert_eq!(f.len(), 1, "{f:?}");
        assert_eq!(f[0].capability, Some(CapabilityValue::ClassicalOnly));
        assert_eq!(
            (f[0].rule.as_str(), f[0].matched.as_str()),
            ("tls-protocols", "MaxVersion")
        );
        let f = run(
            Lang::Go,
            "package k\nimport \"crypto/tls\"\nvar c = tls.Config{MaxVersion: tls.VersionTLS13}",
        );
        assert!(f.is_empty(), "{f:?}");
    }

    #[test]
    fn go_multi_line_list_is_one_capability_and_not_counted_twice() {
        use crate::rules::load_rules;
        use crate::scan::source::source_findings;
        let src = "package k\nimport \"crypto/tls\"\nvar c = tls.Config{\n\tCurvePreferences: []tls.CurveID{\n\t\ttls.X25519MLKEM768,\n\t\ttls.X25519,\n\t},\n}\n";
        let f = run(Lang::Go, src);
        let kinds: Vec<_> = f.iter().map(|f| f.kind.clone()).collect();
        assert_eq!(kinds, [Kind::Capability, Kind::PqcUse], "{f:?}");
        assert_eq!(f[0].capability, Some(CapabilityValue::PqOn));
        assert_eq!(f[1].matched, "X25519MLKEM768");
        // A user rule on a group name: the skip, not a missing rule, keeps it out of the source findings.
        let o = Ontology::embedded();
        let user = "rules:\n  - {id: mine, kind: legacy-use, algorithm: X25519, primitive: key-establishment, lang: go, symbols: [crypto/tls.X25519]}\n";
        let rules =
            load_rules(&[(".pqc-anything/rules/mine.yaml".into(), user.into())], &o).unwrap();
        let facts = extract(Lang::Go, src.as_bytes());
        let r = source_findings("a", Lang::Go, &facts, &rules, &o, GO_GROUP_FIELDS);
        assert!(r.findings.is_empty(), "{:?}", r.findings);
        assert_eq!(
            source_findings("a", Lang::Go, &facts, &rules, &o, &[])
                .findings
                .len(),
            1
        );
    }

    #[test]
    fn node_options_count_only_on_tls_calls() {
        for call in [
            "foo({ maxVersion: 3 })",
            "defineConfig({ maxVersion: '12.0' })",
            "checkCompat({ ecdhCurve: 'X25519' })",
            "obj.configure({ maxVersion: 'TLSv1.2' })",
        ] {
            assert!(run(Lang::JavaScript, call).is_empty(), "{call}");
        }
        for (src, rule) in [
            (
                "const https = require('node:https');\nhttps.createServer({ maxVersion: 'TLSv1.2' });",
                "tls-protocols",
            ),
            (
                "import tls from 'tls';\ntls.createSecureContext({ ecdhCurve: 'X25519' });",
                "tls-groups",
            ),
            (
                "const http2 = require('http2');\nhttp2.createSecureServer({ ecdhCurve: 'P-256' });",
                "tls-groups",
            ),
            (
                "server.setSecureContext({ ecdhCurve: 'X25519' });",
                "tls-groups",
            ),
        ] {
            let f = run(Lang::JavaScript, src);
            assert_eq!(f.len(), 1, "{src}: {f:?}");
            assert_eq!(f[0].rule, rule, "{src}");
        }
    }

    #[test]
    fn node_and_python_source() {
        let f = run(
            Lang::JavaScript,
            "const tls = require('tls');\ntls.createServer({ ecdhCurve: 'X25519' });",
        );
        assert_eq!(f.len(), 1, "{f:?}");
        assert_eq!(f[0].capability, Some(CapabilityValue::ClassicalOnly));
        assert_eq!((f[0].matched.as_str(), f[0].line), ("ecdhCurve", 2));
        let tls = "const tls = require('tls');\ntls.connect({ OPTS });";
        assert!(run(Lang::JavaScript, &tls.replace("OPTS", "ecdhCurve: 'auto'")).is_empty());
        let f = run(
            Lang::JavaScript,
            &tls.replace("OPTS", "maxVersion: 'TLSv1.2'"),
        );
        assert_eq!(f.len(), 1, "{f:?}");
        assert_eq!(f[0].capability, Some(CapabilityValue::ClassicalOnly));
        assert_eq!(
            (f[0].rule.as_str(), f[0].matched.as_str()),
            ("tls-protocols", "maxVersion")
        );
        assert!(
            run(
                Lang::JavaScript,
                &tls.replace("OPTS", "maxVersion: 'TLSv1.3'")
            )
            .is_empty()
        );
        let f = run(
            Lang::Python,
            "import ssl\nctx = ssl.create_default_context()\nctx.set_ecdh_curve(\"prime256v1\")\n",
        );
        assert_eq!(f.len(), 1, "{f:?}");
        assert_eq!(f[0].capability, Some(CapabilityValue::ClassicalOnly));
        assert_eq!(
            (f[0].matched.as_str(), f[0].evidence.clone()),
            ("set_ecdh_curve", Evidence::Source)
        );
    }

    #[test]
    fn c_group_list() {
        let call = |arg: &str| {
            format!("void f(SSL_CTX *ctx) {{ SSL_CTX_set1_groups_list(ctx, {arg}); }}\n")
        };
        let f = run(Lang::C, &call("\"X25519MLKEM768:X25519\""));
        let kinds: Vec<_> = f.iter().map(|f| f.kind.clone()).collect();
        assert_eq!(kinds, [Kind::Capability, Kind::PqcUse], "{f:?}");
        assert_eq!(f[0].capability, Some(CapabilityValue::PqOn));
        assert_eq!(
            (
                f[0].rule.as_str(),
                f[0].matched.as_str(),
                f[0].function.as_deref()
            ),
            ("tls-groups", "SSL_CTX_set1_groups_list", Some("f"))
        );
        assert_eq!(f[0].observers, [Observer::Handshake, Observer::TlsProbe]);
        let f = run(Lang::C, &call("\"X25519:P-256\""));
        assert_eq!(f.len(), 1, "{f:?}");
        assert_eq!(f[0].capability, Some(CapabilityValue::ClassicalOnly));
        let f = run(Lang::Cpp, &call("groups"));
        assert_eq!(f.len(), 1, "{f:?}");
        assert_eq!(f[0].capability, Some(CapabilityValue::Unknown));
        // The 3.5 syntax: a `*` prefix and `/` tuples are read; `DEFAULT` and a `-` removal
        // depend on the linked library, so the list is unknown, never pq-on.
        let f = run(Lang::C, &call("\"*X25519MLKEM768 / X25519:P-256\""));
        assert_eq!(f[0].capability, Some(CapabilityValue::PqOn), "{f:?}");
        // A `?` group is skipped by a library that lacks it: with no other PQC group, unknown.
        let f = run(Lang::C, &call("\"?X25519MLKEM768:X25519\""));
        assert_eq!(f.len(), 1, "{f:?}");
        assert_eq!(f[0].capability, Some(CapabilityValue::Unknown));
        let f = run(Lang::C, &call("\"?X25519MLKEM768:SecP256r1MLKEM768\""));
        assert_eq!(f[0].capability, Some(CapabilityValue::PqOn), "{f:?}");
        for l in ["\"DEFAULT\"", "\"X25519MLKEM768:DEFAULT:-X25519MLKEM768\""] {
            let f = run(Lang::C, &call(l));
            assert_eq!(
                f[0].capability,
                Some(CapabilityValue::Unknown),
                "{l}: {f:?}"
            );
        }
        // Not a group-list call: nothing.
        assert!(
            run(
                Lang::C,
                "void f() { SSL_CTX_set_cipher_list(ctx, \"X25519\"); }"
            )
            .is_empty()
        );
    }
}
