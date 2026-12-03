//! Terraform: AWS load-balancer listener TLS policies and KMS key specs, read line by line
//! (Ruling 6), not with an HCL parser. Confirmed on 2026-12-04 against:
//! - https://docs.aws.amazon.com/elasticloadbalancing/latest/application/describe-ssl-policies.html
//!   and https://docs.aws.amazon.com/elasticloadbalancing/latest/network/describe-ssl-policies.html
//!   ("Security policies with PQ in their names offer hybrid post-quantum key exchange":
//!   X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, on TLS 1.3 only; the CNSA 2.0
//!   policies (ALB only) offer pure ML-KEM-1024; the RFC 9151 and FS policies offer no ML-KEM
//!   group; `ELBSecurityPolicy-2015-05` is on the NLB page only)
//! - https://docs.aws.amazon.com/kms/latest/developerguide/symm-asymm-choose-key-spec.html (key
//!   specs, ML_DSA_44/65/87 included)
//! - https://github.com/hashicorp/terraform-provider-aws/blob/main/website/docs/r/lb_listener.html.markdown
//!   (`ssl_policy`; `aws_alb_listener` is `aws_lb_listener`) and `r/kms_key.html.markdown`
//!   (`customer_master_key_spec`: SYMMETRIC_DEFAULT, RSA_*, HMAC_*, ECC_NIST_P256/P384/P521,
//!   ECC_SECG_P256K1, ML_DSA_44/65/87, SM2, ECC_NIST_EDWARDS25519; `aws_kms_key` has no
//!   `key_spec` argument, so none is read; ML_KEM_* is no value the provider lists)
//!
//! Left out: `aws_cloudfront_distribution` `minimum_protocol_version`. CloudFront's "Supported
//! protocols and ciphers" page names its key exchange groups (X25519MLKEM768 among them) for the
//! service as a whole, not per security policy, so a policy name says nothing about the groups.

use crate::model::{CapabilityValue, Evidence, Finding, KeySize, Observer};
use crate::ontology::Ontology;
use crate::scan::Outcome;
use crate::scan::groups::{At, TLS_LISTENER, capability};
use crate::scan::screen::{Words, use_kind};
use crate::scan::stack::bound;
use std::collections::HashSet;

/// Policies whose AWS doc lists an ML-KEM group: the hybrid `PQ` policies and the CNSA 2.0 ones.
const PQ_POLICIES: &[&str] = &[
    "ELBSecurityPolicy-TLS13-1-3-PQ-2025-09",
    "ELBSecurityPolicy-TLS13-1-2-PQ-2025-09",
    "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09",
    "ELBSecurityPolicy-TLS13-1-2-Ext2-PQ-2025-09",
    "ELBSecurityPolicy-TLS13-1-2-Ext1-PQ-2025-09",
    "ELBSecurityPolicy-TLS13-1-0-PQ-2025-09",
    "ELBSecurityPolicy-TLS13-1-3-FIPS-PQ-2025-09",
    "ELBSecurityPolicy-TLS13-1-2-FIPS-PQ-2025-09",
    "ELBSecurityPolicy-TLS13-1-2-Res-FIPS-PQ-2025-09",
    "ELBSecurityPolicy-TLS13-1-2-Ext2-FIPS-PQ-2025-09",
    "ELBSecurityPolicy-TLS13-1-2-Ext1-FIPS-PQ-2025-09",
    "ELBSecurityPolicy-TLS13-1-2-Ext0-FIPS-PQ-2025-09",
    "ELBSecurityPolicy-TLS13-1-0-FIPS-PQ-2025-09",
    "ELBSecurityPolicy-TLS13-1-3-CNSA2-INTEROP1-FIPS-PQ-2026-07",
    "ELBSecurityPolicy-TLS13-1-2-CNSA2-INTEROP2-FIPS-PQ-2026-07",
];

/// Every other listed policy: with or without TLS 1.3, no ML-KEM group.
const CLASSICAL_POLICIES: &[&str] = &[
    "ELBSecurityPolicy-TLS13-1-3-2021-06",
    "ELBSecurityPolicy-TLS13-1-2-2021-06",
    "ELBSecurityPolicy-TLS13-1-2-Res-2021-06",
    "ELBSecurityPolicy-TLS13-1-2-Ext2-2021-06",
    "ELBSecurityPolicy-TLS13-1-2-Ext1-2021-06",
    "ELBSecurityPolicy-TLS13-1-1-2021-06",
    "ELBSecurityPolicy-TLS13-1-0-2021-06",
    "ELBSecurityPolicy-TLS13-1-3-FIPS-2023-04",
    "ELBSecurityPolicy-TLS13-1-2-FIPS-2023-04",
    "ELBSecurityPolicy-TLS13-1-2-Res-FIPS-2023-04",
    "ELBSecurityPolicy-TLS13-1-2-Ext2-FIPS-2023-04",
    "ELBSecurityPolicy-TLS13-1-2-Ext1-FIPS-2023-04",
    "ELBSecurityPolicy-TLS13-1-2-Ext0-FIPS-2023-04",
    "ELBSecurityPolicy-TLS13-1-1-FIPS-2023-04",
    "ELBSecurityPolicy-TLS13-1-0-FIPS-2023-04",
    "ELBSecurityPolicy-TLS13-1-3-RFC9151-FIPS-2023-07",
    "ELBSecurityPolicy-TLS13-1-2-RFC9151-FIPS-2023-07",
    "ELBSecurityPolicy-TLS13-1-2-Ext0-RFC9151-FIPS-2023-07",
    "ELBSecurityPolicy-TLS13-1-2-RFC9151-INTEROP1-FIPS-2023-07",
    "ELBSecurityPolicy-TLS13-1-2-RFC9151-INTEROP2-FIPS-2023-07",
    "ELBSecurityPolicy-TLS13-1-2-RFC9151-INTEROP3-FIPS-2023-07",
    "ELBSecurityPolicy-TLS13-1-2-RFC9151-INTEROP4-FIPS-2023-07",
    "ELBSecurityPolicy-TLS-1-2-Ext-2018-06",
    "ELBSecurityPolicy-TLS-1-2-2017-01",
    "ELBSecurityPolicy-TLS-1-1-2017-01",
    "ELBSecurityPolicy-2016-08",
    "ELBSecurityPolicy-2015-05",
    "ELBSecurityPolicy-FS-1-2-Res-2020-10",
    "ELBSecurityPolicy-FS-1-2-Res-2019-08",
    "ELBSecurityPolicy-FS-1-2-2019-08",
    "ELBSecurityPolicy-FS-1-1-2019-08",
    "ELBSecurityPolicy-FS-2018-06",
];

/// A KMS key spec: `Ok(Some((algorithm, bits)))`, `Ok(None)` for a symmetric or HMAC key, `Err`
/// for a value the provider does not list.
fn key_spec(spec: &str) -> Result<Option<(&'static str, Option<u32>)>, ()> {
    Ok(Some(match spec {
        "SYMMETRIC_DEFAULT" | "HMAC_224" | "HMAC_256" | "HMAC_384" | "HMAC_512" => return Ok(None),
        "RSA_2048" => ("RSA", Some(2048)),
        "RSA_3072" => ("RSA", Some(3072)),
        "RSA_4096" => ("RSA", Some(4096)),
        "ECC_NIST_P256" | "ECC_SECG_P256K1" => ("ECDSA", Some(256)),
        "ECC_NIST_P384" => ("ECDSA", Some(384)),
        "ECC_NIST_P521" => ("ECDSA", Some(521)),
        "ECC_NIST_EDWARDS25519" => ("Ed25519", None),
        "ML_DSA_44" => ("ML-DSA-44", None),
        "ML_DSA_65" => ("ML-DSA-65", None),
        "ML_DSA_87" => ("ML-DSA-87", None),
        _ => return Err(()),
    }))
}

/// One line, read once: its text without comments, its braces opened minus closed outside
/// strings, whether it ends inside a string, and whether a `/* */` comment runs on past it.
struct Scanned {
    text: String,
    depth: i64,
    open_string: bool,
    in_comment: bool,
}

/// Where the scanner is: in a string, or in a `${ }`/`%{ }` template (or a `{` inside one). A
/// template can hold strings of its own (`"${replace(x, "}", "")}"`), so this is a stack.
#[derive(Clone, Copy, PartialEq)]
enum Ctx {
    Str,
    Tmpl,
}

fn scan_line(line: &str, mut in_comment: bool) -> Scanned {
    let c: Vec<char> = line.chars().collect();
    let (mut text, mut depth, mut stack) = (String::new(), 0i64, Vec::<Ctx>::new());
    let mut i = 0;
    while i < c.len() {
        let (ch, next) = (c[i], c.get(i + 1).copied());
        if in_comment {
            if ch == '*' && next == Some('/') {
                in_comment = false;
                i += 1;
            }
            i += 1;
            continue;
        }
        match (stack.last(), ch, next) {
            (None, '#', _) | (None, '/', Some('/')) => break,
            (None, '/', Some('*')) => {
                in_comment = true;
                i += 2;
                continue;
            }
            (None, '{', _) => depth += 1,
            (None, '}', _) => depth -= 1,
            (None | Some(Ctx::Tmpl), '"', _) => stack.push(Ctx::Str),
            (Some(Ctx::Str), '\\', _) | (Some(Ctx::Str), '$' | '%', Some('$' | '%')) => {
                // An escape, or `$${`/`%%{` (a literal `${`): the next character is text.
                text.push(ch);
                text.extend(next);
                i += 2;
                continue;
            }
            (Some(Ctx::Str), '$' | '%', Some('{')) => {
                stack.push(Ctx::Tmpl);
                text.push(ch);
                text.push('{');
                i += 2;
                continue;
            }
            (Some(Ctx::Str), '"', _) => {
                stack.pop();
            }
            (Some(Ctx::Tmpl), '{', _) => stack.push(Ctx::Tmpl),
            (Some(Ctx::Tmpl), '}', _) => {
                stack.pop();
            }
            _ => {}
        }
        text.push(ch);
        i += 1;
    }
    Scanned {
        text,
        depth,
        open_string: !stack.is_empty(),
        in_comment,
    }
}

/// `resource "<type>" "<name>" {` (a line that opens the block and holds nothing after it).
fn resource_header(line: &str) -> Option<(&str, &str)> {
    let rest = line.trim().strip_prefix("resource")?.trim_start();
    let (ty, rest) = rest.strip_prefix('"')?.split_once('"')?;
    let (name, rest) = rest.trim_start().strip_prefix('"')?.split_once('"')?;
    (rest.trim() == "{").then_some((ty, name))
}

/// `<key> = <value>`, the value as written.
fn attribute(line: &str) -> Option<(&str, &str)> {
    let (k, v) = line.split_once('=')?;
    let k = k.trim();
    let ident = !k.is_empty()
        && k.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-');
    (ident && !v.starts_with('=')).then_some((k, v.trim()))
}

/// The text of a plain string literal; `None` for a variable, a call, a heredoc or a template.
fn literal(v: &str) -> Option<&str> {
    let inner = v.strip_prefix('"')?.strip_suffix('"')?;
    (!inner.contains('"') && !inner.contains("${") && !inner.contains("%{")).then_some(inner)
}

/// `aws_lb_listener` / `aws_alb_listener` `ssl_policy` and `aws_kms_key`
/// `customer_master_key_spec`, read when written directly in the resource block; every other
/// string literal goes to the word matcher; the rest of the file is screened as before.
pub fn terraform_findings(path: &str, text: &str, ont: &Ontology) -> Outcome {
    let words = Words::new(ont, false);
    let (mut out, mut unreadable) = (vec![], vec![]);
    let mut read = HashSet::new();
    let (mut depth, mut in_comment) = (0i64, false);
    let mut heredoc: Option<String> = None;
    let mut resource: Option<(String, String)> = None;
    for (i, raw) in text.lines().enumerate() {
        let line = i as u32 + 1;
        if let Some(end) = &heredoc {
            if raw.trim() == end {
                heredoc = None;
            }
            continue;
        }
        let scanned = scan_line(raw, in_comment);
        in_comment = scanned.in_comment;
        let l = scanned.text;
        if let Some((_, tag)) = l.split_once("<<") {
            let tag = tag.trim().trim_start_matches('-');
            if !tag.is_empty() && tag.chars().all(|c| c.is_alphanumeric() || c == '_') {
                heredoc = Some(tag.to_string());
            }
        }
        let header = (depth == 0).then(|| resource_header(&l)).flatten();
        if let Some((ty, name)) = header {
            resource = Some((ty.to_string(), name.to_string()));
        } else if let Some((key, value)) = attribute(&l) {
            let in_resource = depth == 1 && resource.is_some();
            let (ty, name) = resource.clone().unwrap_or_default();
            let function = resource.as_ref().map(|_| format!("resource {ty}.{name}"));
            let at = |observers| At {
                path,
                line,
                function: function.clone(),
                evidence: Evidence::Config,
                observers,
            };
            let lb = matches!(ty.as_str(), "aws_lb_listener" | "aws_alb_listener");
            match (key, literal(value)) {
                ("ssl_policy", lit) if in_resource && lb => {
                    read.insert(line);
                    let c = match lit {
                        Some(p) if PQ_POLICIES.contains(&p) => CapabilityValue::PqOn,
                        Some(p) if CLASSICAL_POLICIES.contains(&p) => {
                            CapabilityValue::ClassicalOnly
                        }
                        _ => {
                            let why = match lit {
                                Some(p) => format!("{}: not a policy the AWS docs list", bound(p)),
                                None => "not a string literal".to_string(),
                            };
                            unreadable.push(format!("resource {ty}.{name}: ssl_policy {why}"));
                            CapabilityValue::Unknown
                        }
                    };
                    let source = lit.unwrap_or(value);
                    out.push(capability(
                        &at(TLS_LISTENER),
                        "terraform-tls-policy",
                        key,
                        c,
                        source,
                    ));
                }
                ("customer_master_key_spec", lit) if in_resource && ty == "aws_kms_key" => {
                    read.insert(line);
                    let spec = match lit {
                        Some(s) => key_spec(s).map_err(|()| {
                            format!("{}: not a key spec the provider lists", bound(s))
                        }),
                        None => Err("not a string literal".to_string()),
                    };
                    let found = match spec {
                        Ok(k) => k,
                        Err(why) => {
                            unreadable.push(format!(
                                "resource {ty}.{name}: customer_master_key_spec {why}"
                            ));
                            None
                        }
                    };
                    let known = found.and_then(|(alg, bits)| {
                        let a = ont.algorithm(alg)?;
                        Some((a, use_kind(a)?, bits))
                    });
                    if let Some((a, kind, bits)) = known {
                        let c = CapabilityValue::Unknown;
                        out.push(Finding {
                            kind,
                            algorithm: Some(a.name.clone()),
                            primitive: a.primitive.clone(),
                            key_size: bits.map(KeySize::Bits),
                            category: a.category,
                            capability: None,
                            capability_source: None,
                            long_lived: true,
                            ..capability(
                                &at(&[Observer::Command]),
                                "terraform-kms-key-spec",
                                lit.unwrap_or(""),
                                c,
                                "",
                            )
                        });
                    }
                }
                (_, Some(s)) => {
                    read.insert(line);
                    let hits = words.screen(path, s, line, function.as_deref());
                    out.extend(hits.into_iter().map(|f| Finding {
                        rule: "terraform-config".to_string(),
                        evidence: Evidence::Config,
                        observers: vec![],
                        ..f
                    }));
                }
                _ => {}
            }
        }
        if scanned.open_string {
            unreadable.push(format!(
                "line {line}: a string not closed on its line; the blocks after it may be misread"
            ));
        }
        depth += scanned.depth;
        if depth < 0 {
            unreadable.push(format!(
                "line {line}: a `}}` with no block open; the blocks after it may be misread"
            ));
            depth = 0;
        }
        if depth == 0 {
            resource = None;
        }
    }
    // The rest of the file, as the text screen read it before: comments, heredocs, other values.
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
    use crate::model::{CapabilityValue, Evidence, Finding, KeySize, Kind, Observer};

    fn run(text: &str) -> Outcome {
        terraform_findings("main.tf", text, &Ontology::embedded())
    }
    fn listener(body: &str) -> String {
        format!(
            "resource \"aws_lb_listener\" \"web\" {{\n  load_balancer_arn = aws_lb.web.arn\n  port              = 443\n  protocol          = \"HTTPS\"\n{body}}}\n"
        )
    }
    fn caps(f: &[Finding]) -> Vec<(&str, u32, Option<CapabilityValue>, Option<&str>)> {
        f.iter()
            .filter(|f| f.kind == Kind::Capability)
            .map(|f| {
                (
                    f.rule.as_str(),
                    f.line,
                    f.capability.clone(),
                    f.capability_source.as_deref(),
                )
            })
            .collect()
    }

    #[test]
    fn lb_policy_pq() {
        let o = run(&listener(
            "  ssl_policy        = \"ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09\"\n",
        ));
        assert_eq!(
            caps(&o.findings),
            [(
                "terraform-tls-policy",
                5,
                Some(CapabilityValue::PqOn),
                Some("ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09")
            )],
            "{:?}",
            o.findings
        );
        let f = &o.findings[0];
        assert_eq!(o.findings.len(), 1);
        assert_eq!(f.matched, "ssl_policy");
        assert_eq!(f.function.as_deref(), Some("resource aws_lb_listener.web"));
        assert_eq!(f.evidence, Evidence::Config);
        assert_eq!(f.observers, [Observer::Handshake, Observer::TlsProbe]);
        assert!(o.unreadable.is_empty());
    }

    #[test]
    fn lb_policy_classical() {
        for p in [
            "ELBSecurityPolicy-2016-08",
            "ELBSecurityPolicy-TLS13-1-2-2021-06",
            "ELBSecurityPolicy-FS-1-2-Res-2020-10",
        ] {
            let t = listener(&format!("  ssl_policy = \"{p}\"\n"))
                .replace("aws_lb_listener", "aws_alb_listener");
            let o = run(&t);
            assert_eq!(
                caps(&o.findings),
                [(
                    "terraform-tls-policy",
                    5,
                    Some(CapabilityValue::ClassicalOnly),
                    Some(p)
                )],
                "{:?}",
                o.findings
            );
            assert_eq!(
                o.findings[0].function.as_deref(),
                Some("resource aws_alb_listener.web")
            );
        }
    }

    #[test]
    fn lb_policy_variable_is_unknown() {
        for (v, note) in [
            ("var.policy", "not a string literal"),
            ("lookup(local.p, \"a\")", "not a string literal"),
            ("\"${var.policy}\"", "not a string literal"),
            ("<<EOT", "not a string literal"),
            (
                "\"ELBSecurityPolicy-Made-Up-PQ\"",
                "not a policy the AWS docs list",
            ),
        ] {
            let body = if v == "<<EOT" {
                "  ssl_policy = <<EOT\nELBSecurityPolicy-TLS13-1-3-PQ-2025-09\nEOT\n".to_string()
            } else {
                format!("  ssl_policy = {v}\n")
            };
            let o = run(&listener(&body));
            assert_eq!(
                caps(&o.findings)
                    .iter()
                    .map(|c| (c.0, c.1, c.2.clone()))
                    .collect::<Vec<_>>(),
                [("terraform-tls-policy", 5, Some(CapabilityValue::Unknown))],
                "{v}: {:?}",
                o.findings
            );
            assert_eq!(o.unreadable.len(), 1, "{v}");
            assert!(o.unreadable[0].contains(note), "{v}: {:?}", o.unreadable);
            assert!(
                o.unreadable[0].starts_with("resource aws_lb_listener.web: ssl_policy"),
                "{:?}",
                o.unreadable
            );
        }
    }

    #[test]
    fn kms_rsa_key_spec() {
        let t = "resource \"aws_kms_key\" \"sign\" {\n  description              = \"release signing\"\n  key_usage                = \"SIGN_VERIFY\"\n  customer_master_key_spec = \"RSA_3072\"\n}\n";
        let o = run(t);
        assert_eq!(o.findings.len(), 1, "{:?}", o.findings);
        let f = &o.findings[0];
        assert_eq!(
            (
                f.kind.clone(),
                f.algorithm.as_deref(),
                f.rule.as_str(),
                f.line
            ),
            (Kind::LegacyUse, Some("RSA"), "terraform-kms-key-spec", 4)
        );
        assert_eq!(f.key_size, Some(KeySize::Bits(3072)));
        assert!(f.long_lived);
        assert_eq!(f.observers, [Observer::Command]);
        assert_eq!(f.function.as_deref(), Some("resource aws_kms_key.sign"));
        assert_eq!(f.matched, "RSA_3072");
        for (spec, alg) in [
            ("ECC_NIST_P384", "ECDSA"),
            ("ECC_SECG_P256K1", "ECDSA"),
            ("ECC_NIST_EDWARDS25519", "Ed25519"),
        ] {
            let f = run(&t.replace("RSA_3072", spec)).findings;
            assert_eq!(f.len(), 1, "{spec}: {f:?}");
            assert_eq!(f[0].algorithm.as_deref(), Some(alg), "{spec}");
            assert_eq!(f[0].kind, Kind::LegacyUse);
        }
        // Nothing for symmetric and HMAC keys; a spec the provider does not list is a note.
        for spec in ["SYMMETRIC_DEFAULT", "HMAC_256"] {
            let o = run(&t.replace("RSA_3072", spec));
            assert!(o.findings.is_empty() && o.unreadable.is_empty(), "{spec}");
        }
        for spec in ["SM2", "ML_KEM_768"] {
            let o = run(&t.replace("RSA_3072", spec));
            assert!(o.findings.is_empty(), "{spec}: {:?}", o.findings);
            assert_eq!(o.unreadable.len(), 1, "{spec}");
        }
        let o = run(&t.replace("\"RSA_3072\"", "var.spec"));
        assert!(o.findings.is_empty(), "{:?}", o.findings);
        assert_eq!(
            o.unreadable,
            ["resource aws_kms_key.sign: customer_master_key_spec not a string literal"]
        );
    }

    #[test]
    fn kms_ml_dsa_key_spec() {
        for (spec, alg) in [
            ("ML_DSA_44", "ML-DSA-44"),
            ("ML_DSA_65", "ML-DSA-65"),
            ("ML_DSA_87", "ML-DSA-87"),
        ] {
            let t = format!(
                "resource \"aws_kms_key\" \"pq\" {{\n  key_usage = \"SIGN_VERIFY\"\n  customer_master_key_spec = \"{spec}\"\n}}\n"
            );
            let f = run(&t).findings;
            assert_eq!(f.len(), 1, "{f:?}");
            assert_eq!(
                (f[0].kind.clone(), f[0].algorithm.as_deref(), f[0].line),
                (Kind::PqcUse, Some(alg), 3)
            );
            assert!(f[0].long_lived);
        }
    }

    #[test]
    fn nested_blocks_and_comments() {
        let t = "# a listener with RSA in a comment\n/* resource \"aws_lb_listener\" \"x\" {\n  ssl_policy = \"ELBSecurityPolicy-2016-08\"\n} */\nresource \"aws_lb_listener\" \"web\" { // the front door\n  default_action {\n    type = \"forward\"\n    ssl_policy = \"ELBSecurityPolicy-2016-08\"\n  }\n  tags = { Name = \"web}\" } # a } in a string\n  ssl_policy = \"ELBSecurityPolicy-TLS13-1-3-PQ-2025-09\" // pq\n}\nresource \"aws_kms_key\" \"k\" {\n  description = \"wraps the DES key\"\n  customer_master_key_spec = \"SYMMETRIC_DEFAULT\"\n}\n";
        let o = run(t);
        let got: Vec<_> = o
            .findings
            .iter()
            .map(|f| (f.rule.as_str(), f.line, f.matched.as_str()))
            .collect();
        assert_eq!(
            got,
            [
                ("terraform-tls-policy", 11, "ssl_policy"),
                ("terraform-config", 14, "DES"),
                ("screen-RSA", 1, "RSA"),
            ],
            "{:?}",
            o.findings
        );
        assert_eq!(o.findings[0].capability, Some(CapabilityValue::PqOn));
        assert_eq!(
            o.findings[1].function.as_deref(),
            Some("resource aws_kms_key.k")
        );
        assert!(o.findings[1].observers.is_empty());
        assert!(o.unreadable.is_empty(), "{:?}", o.unreadable);
    }

    #[test]
    fn a_quoted_brace_in_a_template_keeps_the_block() {
        let t = "resource \"aws_lb_listener\" \"a\" {\n  name = \"${replace(var.x, \"}\", \"\")}\"\n  ssl_policy = \"ELBSecurityPolicy-2016-08\"\n}\n";
        let o = run(t);
        assert_eq!(
            caps(&o.findings),
            [(
                "terraform-tls-policy",
                3,
                Some(CapabilityValue::ClassicalOnly),
                Some("ELBSecurityPolicy-2016-08")
            )],
            "{:?}",
            o.findings
        );
        assert!(o.unreadable.is_empty(), "{:?}", o.unreadable);
        // `$${` is a literal `${`, not a template.
        let o = run(&listener(
            "  name = \"$${x\"\n  ssl_policy = \"ELBSecurityPolicy-2016-08\"\n",
        ));
        assert_eq!(caps(&o.findings).len(), 1, "{:?}", o.findings);
        assert!(o.unreadable.is_empty(), "{:?}", o.unreadable);
    }

    #[test]
    fn a_brace_count_that_goes_wrong_is_a_note() {
        let o = run(
            "}\nresource \"aws_kms_key\" \"k\" {\n  customer_master_key_spec = \"RSA_2048\"\n}\n",
        );
        assert_eq!(
            o.unreadable,
            ["line 1: a `}` with no block open; the blocks after it may be misread"]
        );
        assert_eq!(o.findings.len(), 1, "{:?}", o.findings);
        let o = run(&listener(
            "  name = \"open\n  ssl_policy = \"ELBSecurityPolicy-2016-08\"\n",
        ));
        let want = "line 5: a string not closed on its line; the blocks after it may be misread";
        assert!(o.unreadable.iter().any(|u| u == want), "{:?}", o.unreadable);
    }

    #[test]
    fn a_kms_key_with_no_finding_still_closes_its_block() {
        // A SYMMETRIC_DEFAULT key gives nothing; the next resource is still read at depth 1.
        let t = "resource \"aws_kms_key\" \"k\" {\n  customer_master_key_spec = \"SYMMETRIC_DEFAULT\"\n}\nresource \"aws_kms_key\" \"r\" {\n  customer_master_key_spec = \"RSA_2048\"\n}\n";
        let f = run(t).findings;
        assert_eq!(f.len(), 1, "{f:?}");
        assert_eq!(f[0].function.as_deref(), Some("resource aws_kms_key.r"));
    }

    #[test]
    fn hostile_input_does_not_panic() {
        let t = std::time::Instant::now();
        for s in [
            "{".repeat(100_000),
            "}".repeat(100_000),
            "/*".repeat(50_000),
            "\"${".repeat(50_000),
            listener("  ssl_policy = <<EOT\n").repeat(5_000),
        ] {
            run(&s);
        }
        assert!(t.elapsed().as_secs() < 5);
    }
}
