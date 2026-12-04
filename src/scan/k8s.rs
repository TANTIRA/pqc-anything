//! Kubernetes manifests: the ingress-nginx controller `ConfigMap`, `Ingress` annotations and
//! cert-manager `Certificate` private keys. Confirmed on 2026-12-04 against:
//! - https://kubernetes.github.io/ingress-nginx/user-guide/nginx-configuration/configmap/
//!   (`ssl-ecdh-curve`, default `auto`; `ssl-protocols`, default `TLSv1.2 TLSv1.3`)
//! - https://kubernetes.github.io/ingress-nginx/user-guide/nginx-configuration/annotations/
//!   (`nginx.ingress.kubernetes.io/ssl-ciphers` sets `ssl_ciphers` for the server; `proxy-ssl-*`
//!   is for the backend; no annotation sets curves or server protocols)
//! - https://cert-manager.io/docs/reference/api-docs/ (`Certificate`, `cert-manager.io/v1`;
//!   `CertificatePrivateKey`: `RSA` 2048/4096/8192, default 2048; `ECDSA` 256/384/521, default
//!   256; `Ed25519`, size ignored)
//! - https://github.com/cert-manager/cert-manager/blob/master/pkg/util/pki/generate.go (an unset
//!   algorithm generates RSA, size 2048). The same branch's `types_certificate.go` adds `MLDSA`
//!   behind the `MLDSAPrivateKeys` feature gate, in no release yet: it is a note, not a PQC use.

use crate::model::{CapabilityValue, Evidence, Finding, KeySize, Kind, Primitive};
use crate::ontology::{Ontology, Policy};
use crate::scan::Outcome;
use crate::scan::chooses_in::too_deep;
use crate::scan::groups::{At, TLS_LISTENER, capability, list_findings};
use crate::scan::screen::Words;
use crate::scan::stack::bound;
use serde_yaml_ng::Value;
use std::cell::RefCell;
use std::collections::HashSet;

const ANNOTATION: &str = "nginx.ingress.kubernetes.io/";

/// One document of a YAML stream: its number (1-based, counting documents with content), its
/// lines, the file line it starts on, and its value (`None`: it did not parse).
struct Doc<'a> {
    n: usize,
    lines: Vec<&'a str>,
    first_line: u32,
    value: Option<Value>,
}

/// shortcut: documents are split on lines that start with `---`, so a `---` line inside a block
/// scalar splits it too (that document becomes a note); parse with positions if one ever does.
fn documents(text: &str) -> Vec<Doc<'_>> {
    let mut pieces: Vec<(u32, Vec<&str>)> = vec![(1, vec![])];
    for (i, l) in text.lines().enumerate() {
        let sep = l
            .strip_prefix("---")
            .is_some_and(|r| r.is_empty() || r.starts_with([' ', '\t']));
        match pieces.last_mut() {
            _ if sep => pieces.push((i as u32 + 2, vec![])),
            Some((_, lines)) => lines.push(l),
            None => {}
        }
    }
    let content = |l: &&str| !l.trim().is_empty() && !l.trim().starts_with('#');
    pieces
        .into_iter()
        .filter(|(_, lines)| lines.iter().any(content))
        .enumerate()
        .map(|(n, (first_line, lines))| {
            let src = lines.join("\n");
            let value = (!too_deep(&src))
                .then(|| serde_yaml_ng::from_str::<Value>(&src).ok())
                .flatten();
            Doc {
                n: n + 1,
                lines,
                first_line,
                value,
            }
        })
        .collect()
}

fn kind_of(v: &Value) -> Option<(&str, &str)> {
    Some((v.get("apiVersion")?.as_str()?, v.get("kind")?.as_str()?))
}

/// `{{` and a document that does not parse.
fn templated(text: &str, docs: &[Doc]) -> bool {
    text.contains("{{") && docs.iter().any(|d| d.value.is_none())
}

/// A Helm template does not parse as YAML until it is rendered: `{{`, a document that does not
/// parse, and the two keys. `{{` in a manifest that parses (a PrometheusRule's `$labels`) is not.
pub fn is_helm_template(text: &str) -> bool {
    let key = |k: &str| text.lines().any(|l| l.starts_with(k));
    key("apiVersion:") && key("kind:") && templated(text, &documents(text))
}

/// Some document is a map with a string `apiVersion` and `kind`, and the file is no Helm template.
pub fn is_kubernetes(text: &str) -> bool {
    let docs = documents(text);
    !templated(text, &docs)
        && docs
            .iter()
            .any(|d| d.value.as_ref().and_then(kind_of).is_some())
}

/// The file line of the last of `keys`, each looked for at the start of a line (after indentation
/// or `- `) below the one before; the document's first line when one is not found.
/// shortcut: a key in a flow mapping (`{a: b}`) gets its parent's line.
fn line_of(d: &Doc, keys: &[&str]) -> u32 {
    let mut at = 0;
    for k in keys {
        let found = d.lines[at..].iter().position(|l| {
            let t = l.trim_start();
            let t = t.strip_prefix("- ").unwrap_or(t).trim_start();
            let t = t.strip_prefix(['"', '\'']).unwrap_or(t);
            t.strip_prefix(k)
                .is_some_and(|r| r.trim_start_matches(['"', '\'']).starts_with(':'))
        });
        match found {
            Some(i) => at += i,
            None => return d.first_line,
        }
    }
    d.first_line + at as u32
}

/// The string entries of the map at `keys`, in file order.
fn strings<'v>(v: &'v Value, keys: &[&str]) -> Vec<(&'v str, &'v str)> {
    let m = keys
        .iter()
        .try_fold(v, |v, k| v.get(k))
        .and_then(Value::as_mapping);
    m.into_iter()
        .flatten()
        .filter_map(|(k, v)| Some((k.as_str()?, v.as_str()?)))
        .collect()
}

/// The algorithm and key size a released cert-manager generates, or why the value is not read.
fn private_key(pk: Option<&Value>) -> Result<(&'static str, Option<u64>), &'static str> {
    const NOT_DOCUMENTED: &str = "privateKey not one cert-manager documents";
    let get = |k: &str| pk.and_then(|p| p.get(k));
    let size = match get("size") {
        None => None,
        Some(s) => Some(s.as_u64().ok_or(NOT_DOCUMENTED)?),
    };
    let algorithm = match get("algorithm") {
        None => "RSA",
        Some(a) => a.as_str().ok_or(NOT_DOCUMENTED)?,
    };
    match algorithm {
        "RSA" => Ok(("RSA", Some(size.unwrap_or(2048)))),
        "ECDSA" => Ok(("ECDSA", Some(size.unwrap_or(256)))),
        "Ed25519" => Ok(("Ed25519", None)),
        a if a.eq_ignore_ascii_case("MLDSA") => {
            Err("privateKey MLDSA: behind a feature gate, not in a released cert-manager")
        }
        _ => Err(NOT_DOCUMENTED),
    }
}

/// Every document that parses is read; one that does not is a note. Settings no pack rule reads
/// go to the word matcher; the rest of the file is screened as before, without the lines read.
pub fn k8s_findings(
    path: &str,
    text: &str,
    ont: &Ontology,
    policy: &Policy,
    min_category: u8,
) -> Outcome {
    let words = Words::new(ont, false);
    let (mut out, mut unreadable) = (vec![], vec![]);
    // The lines a pack rule read: the screen of the rest leaves them out.
    let read = RefCell::new(HashSet::new());
    for d in documents(text) {
        let Some(v) = &d.value else {
            unreadable.push(format!("document {}: not read", d.n));
            continue;
        };
        let Some((api, kind)) = kind_of(v) else {
            continue;
        };
        let name = v
            .get("metadata")
            .and_then(|m| m.get("name"))
            .and_then(Value::as_str);
        let at = |keys: &[&str]| At {
            path,
            line: {
                let line = line_of(&d, keys);
                read.borrow_mut().insert(line);
                line
            },
            function: Some(match name {
                Some(n) => format!("{kind} {n}"),
                None => kind.to_string(),
            }),
            evidence: Evidence::Config,
            observers: TLS_LISTENER,
        };
        // `ssl-*` sets up the controller's listener; `proxy-ssl-*` and the like make it a client.
        let screen = |keys: &[&str], key: &str, value: &str| -> Vec<Finding> {
            let a = at(keys);
            let observers = if key.starts_with("ssl-") {
                TLS_LISTENER
            } else {
                &[]
            };
            let hits = words.screen(path, value, a.line, a.function.as_deref());
            hits.into_iter()
                .map(|f| Finding {
                    rule: "ingress-config".to_string(),
                    evidence: Evidence::Config,
                    observers: observers.to_vec(),
                    ..f
                })
                .collect()
        };
        let data = strings(v, &["data"]);
        let controller = data
            .iter()
            .any(|(k, _)| matches!(*k, "ssl-ecdh-curve" | "ssl-protocols"));
        match kind {
            "ConfigMap" if controller => {
                for (k, value) in data {
                    let keys = ["data", k];
                    read.borrow_mut().insert(line_of(&d, &keys));
                    match k {
                        "ssl-ecdh-curve" if value.trim() == "auto" => {}
                        "ssl-ecdh-curve" => {
                            let groups: Vec<&str> = value.trim().split(':').collect();
                            let o = (ont, policy, min_category);
                            out.extend(list_findings(
                                &at(&keys),
                                "tls-groups",
                                k,
                                &groups,
                                value,
                                o,
                            ));
                        }
                        "ssl-protocols" if !value.split_whitespace().any(|p| p == "TLSv1.3") => {
                            let c = CapabilityValue::ClassicalOnly;
                            out.push(capability(&at(&keys), "tls-protocols", k, c, value));
                        }
                        "ssl-protocols" => {}
                        _ => out.extend(screen(&keys, k, value)),
                    }
                }
            }
            "Ingress" => {
                for (k, value) in strings(v, &["metadata", "annotations"]) {
                    if let Some(short) = k.strip_prefix(ANNOTATION) {
                        out.extend(screen(&["metadata", "annotations", k], short, value));
                    }
                }
            }
            "Certificate" if api.starts_with("cert-manager.io/") && api != "cert-manager.io/v1" => {
                // Older versions name their fields differently: v1's defaults would be wrong.
                read.borrow_mut().insert(line_of(&d, &["apiVersion"]));
                unreadable.push(format!(
                    "Certificate {}: apiVersion {} not read; v1 only",
                    bound(name.unwrap_or("")),
                    bound(api)
                ));
            }
            "Certificate" if api == "cert-manager.io/v1" => {
                let pk = v.get("spec").and_then(|s| s.get("privateKey"));
                let (alg, size) = match private_key(pk) {
                    Ok(k) => k,
                    Err(why) => {
                        let line = line_of(&d, &["spec", "privateKey", "algorithm"]);
                        read.borrow_mut().insert(line);
                        unreadable.push(format!("document {}: {why}", d.n));
                        continue;
                    }
                };
                let keys: &[&str] = match pk.and_then(|p| p.get("algorithm")) {
                    Some(_) => &["spec", "privateKey", "algorithm"],
                    None => &["kind"],
                };
                let Some(a) = ont.algorithm(alg) else {
                    continue;
                };
                let c = CapabilityValue::Unknown;
                out.push(Finding {
                    kind: Kind::LegacyUse,
                    algorithm: Some(a.name.clone()),
                    primitive: Primitive::Signature,
                    key_size: size.map(|s| KeySize::Bits(s as u32)),
                    category: a.category,
                    capability: None,
                    capability_source: None,
                    long_lived: true,
                    ..capability(&at(keys), "cert-manager-key", &a.name, c, "")
                });
            }
            _ => {}
        }
    }
    // The rest of the file, as the text screen read it before: comments and other kinds' values.
    let read = read.into_inner();
    let rest = Words::new(ont, true).screen(path, text, 1, None);
    out.extend(rest.into_iter().filter(|f| !read.contains(&f.line)));
    Outcome {
        findings: out,
        unreadable,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{CapabilityValue, Evidence, Finding, KeySize, Kind, Observer, Primitive};

    fn run(text: &str) -> Outcome {
        let o = Ontology::embedded();
        k8s_findings("k.yaml", text, &o, o.policy("nist").unwrap(), 1)
    }
    fn of(f: &[Finding], k: Kind) -> Vec<&Finding> {
        f.iter().filter(|f| f.kind == k).collect()
    }
    const CM: &str =
        "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: ingress-nginx-controller\ndata:\n";
    fn cert(private_key: &str) -> String {
        format!(
            "apiVersion: cert-manager.io/v1\nkind: Certificate\nmetadata:\n  name: web\nspec:\n  secretName: web-tls\n{private_key}"
        )
    }

    #[test]
    fn configmap_group_list() {
        let f = run(&format!(
            "{CM}  allow-snippet-annotations: \"false\"\n  ssl-ecdh-curve: X25519MLKEM768:X25519\n"
        ))
        .findings;
        let c = of(&f, Kind::Capability);
        assert_eq!(c.len(), 1, "{f:?}");
        assert_eq!(c[0].capability, Some(CapabilityValue::PqOn));
        assert_eq!(
            (c[0].rule.as_str(), c[0].matched.as_str(), c[0].line),
            ("tls-groups", "ssl-ecdh-curve", 7)
        );
        assert_eq!(
            c[0].function.as_deref(),
            Some("ConfigMap ingress-nginx-controller")
        );
        assert_eq!(c[0].evidence, Evidence::Config);
        assert_eq!(c[0].observers, [Observer::Handshake, Observer::TlsProbe]);
        let p = of(&f, Kind::PqcUse);
        assert_eq!(p.len(), 1, "{f:?}");
        assert_eq!(p[0].algorithm.as_deref(), Some("X25519MLKEM768"));
        assert!(of(&f, Kind::LegacyUse).is_empty(), "{f:?}");
        // `auto` is the library default, not a list.
        assert!(
            run(&format!("{CM}  ssl-ecdh-curve: auto\n"))
                .findings
                .is_empty()
        );
    }

    #[test]
    fn configmap_protocols() {
        let f = run(&format!("{CM}  ssl-protocols: TLSv1.2\n")).findings;
        assert_eq!(f.len(), 1, "{f:?}");
        assert_eq!(f[0].capability, Some(CapabilityValue::ClassicalOnly));
        assert_eq!((f[0].rule.as_str(), f[0].line), ("tls-protocols", 6));
        let f = run(&format!("{CM}  ssl-protocols: TLSv1.2 TLSv1.3\n")).findings;
        assert!(f.is_empty(), "{f:?}");
        // Another `ssl-` key of the same ConfigMap goes to the word matcher.
        let f = run(&format!(
            "{CM}  ssl-protocols: TLSv1.3\n  ssl-ciphers: ECDHE-RSA-AES128-GCM-SHA256\n"
        ))
        .findings;
        let names: Vec<_> = f
            .iter()
            .map(|f| (f.rule.as_str(), f.matched.as_str(), f.line))
            .collect();
        assert_eq!(
            names,
            [
                ("ingress-config", "RSA", 7),
                ("ingress-config", "AES-128", 7)
            ]
        );
    }

    #[test]
    fn ingress_annotations() {
        let t = "apiVersion: networking.k8s.io/v1\nkind: Ingress\nmetadata:\n  name: web\n  annotations:\n    nginx.ingress.kubernetes.io/ssl-redirect: \"true\"\n    nginx.ingress.kubernetes.io/ssl-ciphers: ECDHE-RSA-AES128-GCM-SHA256\n    nginx.ingress.kubernetes.io/proxy-ssl-ciphers: DES-CBC3-SHA\n    other.io/note: RSA\nspec: {}\n";
        let f = run(t).findings;
        let got: Vec<_> = f
            .iter()
            .map(|f| {
                (
                    f.rule.as_str(),
                    f.matched.as_str(),
                    f.line,
                    f.observers.len(),
                )
            })
            .collect();
        assert_eq!(
            got,
            [
                ("ingress-config", "RSA", 7, 2),
                ("ingress-config", "AES-128", 7, 2),
                ("ingress-config", "DES", 8, 0),
                ("screen-RSA", "RSA", 9, 0),
            ],
            "{f:?}"
        );
        assert_eq!(f[0].function.as_deref(), Some("Ingress web"));
    }

    #[test]
    fn certificate_rsa_with_size() {
        let f = run(&cert("  privateKey:\n    algorithm: RSA\n    size: 4096\n")).findings;
        assert_eq!(f.len(), 1, "{f:?}");
        let f = &f[0];
        assert_eq!(
            (f.kind.clone(), f.algorithm.as_deref()),
            (Kind::LegacyUse, Some("RSA"))
        );
        assert_eq!((f.rule.as_str(), f.line), ("cert-manager-key", 8));
        assert_eq!(f.key_size, Some(KeySize::Bits(4096)));
        assert_eq!(f.primitive, Primitive::Signature);
        assert!(f.long_lived);
        assert_eq!(f.function.as_deref(), Some("Certificate web"));
        assert_eq!(f.observers, [Observer::Handshake, Observer::TlsProbe]);
        assert_eq!(f.evidence, Evidence::Config);
    }

    #[test]
    fn certificate_default_is_rsa() {
        for t in [
            cert(""),
            cert("  privateKey:\n    rotationPolicy: Always\n"),
        ] {
            let f = run(&t).findings;
            assert_eq!(f.len(), 1, "{f:?}");
            assert_eq!(f[0].algorithm.as_deref(), Some("RSA"));
            assert_eq!(f[0].key_size, Some(KeySize::Bits(2048)));
            assert_eq!(f[0].line, 2); // the line of `kind:`
        }
    }

    #[test]
    fn certificate_ecdsa() {
        let f = run(&cert("  privateKey:\n    algorithm: ECDSA\n")).findings;
        assert_eq!(f.len(), 1, "{f:?}");
        assert_eq!(f[0].algorithm.as_deref(), Some("ECDSA"));
        assert_eq!(
            (f[0].key_size.clone(), f[0].line),
            (Some(KeySize::Bits(256)), 8)
        );
        let f = run(&cert(
            "  privateKey:\n    algorithm: ECDSA\n    size: 384\n",
        ))
        .findings;
        assert_eq!(f[0].key_size, Some(KeySize::Bits(384)));
        let f = run(&cert(
            "  privateKey:\n    algorithm: Ed25519\n    size: 256\n",
        ))
        .findings;
        assert_eq!(
            (f[0].algorithm.as_deref(), f[0].key_size.clone()),
            (Some("Ed25519"), None)
        );
    }

    #[test]
    fn certificate_ml_dsa_is_a_note() {
        // MLDSA is behind a feature gate on cert-manager's main branch, in no release.
        for alg in ["MLDSA", "mldsa"] {
            let o = run(&cert(&format!(
                "  privateKey:\n    algorithm: {alg}\n    size: 65\n"
            )));
            assert!(o.findings.is_empty(), "{:?}", o.findings);
            assert_eq!(
                o.unreadable,
                [
                    "document 1: privateKey MLDSA: behind a feature gate, not in a released cert-manager"
                ]
            );
        }
    }

    #[test]
    fn older_certificate_versions_are_a_note() {
        let t = cert("").replace("cert-manager.io/v1", "cert-manager.io/v1alpha2");
        let o = run(&t);
        assert!(o.findings.is_empty(), "{:?}", o.findings);
        assert_eq!(
            o.unreadable,
            ["Certificate web: apiVersion cert-manager.io/v1alpha2 not read; v1 only"]
        );
    }

    #[test]
    fn templates_in_values_that_parse_are_read() {
        let t = format!(
            "apiVersion: monitoring.coreos.com/v1\nkind: PrometheusRule\nmetadata:\n  name: r\nspec:\n  groups:\n    - name: g\n      rules:\n        - alert: Down\n          annotations:\n            summary: \"{{{{ $labels.instance }}}} is down\"\n---\n{CM}  ssl-protocols: TLSv1.2\n"
        );
        assert!(is_kubernetes(&t) && !is_helm_template(&t));
        let f = run(&t).findings;
        assert_eq!(f.len(), 1, "{f:?}");
        assert_eq!((f[0].rule.as_str(), f[0].line), ("tls-protocols", 18));
    }

    #[test]
    fn an_unknown_algorithm_is_a_note() {
        let o = run(&cert("  privateKey:\n    algorithm: DSA\n"));
        assert!(o.findings.is_empty(), "{:?}", o.findings);
        assert_eq!(
            o.unreadable,
            ["document 1: privateKey not one cert-manager documents"]
        );
    }

    #[test]
    fn a_bad_document_does_not_stop_the_file() {
        let t = format!(
            "# leading comment\n---\nkind: [unclosed\n---\n{}---\n{}",
            cert("  privateKey:\n    algorithm: ECDSA\n"),
            cert("")
        );
        let o = run(&t);
        assert_eq!(o.unreadable, ["document 1: not read"]);
        let lines: Vec<_> = o
            .findings
            .iter()
            .map(|f| (f.algorithm.as_deref(), f.line))
            .collect();
        // Document 1 is the bad one; line numbers count across documents.
        assert_eq!(
            lines,
            [(Some("ECDSA"), 12), (Some("RSA"), 15)],
            "{:?}",
            o.findings
        );
        let deep = format!("{}\n---\n{}", "[".repeat(100), cert(""));
        assert_eq!(run(&deep).unreadable, ["document 1: not read"]);
    }

    #[test]
    fn issuers_give_nothing() {
        let t = "apiVersion: cert-manager.io/v1\nkind: Issuer\nmetadata:\n  name: a\nspec:\n  selfSigned: {}\n---\napiVersion: cert-manager.io/v1\nkind: ClusterIssuer\nmetadata:\n  name: b\nspec:\n  selfSigned: {}\n";
        assert!(is_kubernetes(t));
        let o = run(t);
        assert!(o.findings.is_empty() && o.unreadable.is_empty());
    }

    #[test]
    fn not_kubernetes() {
        let wf = "name: ci\non: [push]\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo ${{ secrets.KEY }}\n";
        assert!(!is_kubernetes(wf));
        assert!(!is_helm_template(wf));
        assert!(!is_kubernetes("cipher: aes-128-gcm\n"));
        assert!(!is_kubernetes("not: [yaml"));
        let helm = "{{- if .Values.tls }}\napiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: {{ .Release.Name }}\n{{- end }}\n";
        assert!(!is_kubernetes(helm));
        assert!(is_helm_template(helm));
        assert!(is_kubernetes(&cert("")));
    }

    #[test]
    fn hostile_input_does_not_panic() {
        let t = std::time::Instant::now();
        for s in [
            "---\n".repeat(50_000),
            format!("{CM}  ssl-ecdh-curve: {}\n", "X25519:".repeat(20_000)),
            format!(
                "{}{}",
                cert(""),
                "---\nkind: x\napiVersion: v1\n".repeat(10_000)
            ),
            "a: b\n".repeat(50_000),
        ] {
            run(&s);
            is_kubernetes(&s);
        }
        assert!(t.elapsed().as_secs() < 5);
    }
}
