//! The nginx and sshd configuration packs. Neither follows `include`; each one leaves a note.
use crate::model::{CapabilityValue, Evidence, Finding, Primitive};
use crate::ontology::{Ontology, Policy};
use crate::scan::Outcome;
use crate::scan::groups::{At, SSH_SERVER, TLS_LISTENER, capability, list_findings};
use crate::scan::screen::Words;
use crate::scan::stack::bound;

/// shortcut: blocks nested deeper than this stop the nginx read (findings so far are kept, a note
/// says so); real configurations nest three or four levels, raise it if one needs more.
const MAX_DEPTH: usize = 32;

fn name_and_parent(path: &str) -> (&str, Option<&str>, &str) {
    let (dir, name) = path.rsplit_once('/').unwrap_or(("", path));
    let parent = (!dir.is_empty()).then(|| dir.rsplit('/').next().unwrap_or(dir));
    (name, parent, dir)
}

/// nginx*.conf, **/nginx/**/*.conf, **/sites-available/*, **/sites-enabled/*, **/conf.d/*.conf
pub fn is_nginx(path: &str) -> bool {
    let (name, parent, dir) = name_and_parent(path);
    let conf = name.ends_with(".conf");
    (conf && name.starts_with("nginx"))
        || (conf && dir.split('/').any(|d| d == "nginx"))
        || matches!(parent, Some("sites-available" | "sites-enabled"))
        || (conf && parent == Some("conf.d"))
}

/// sshd_config, **/sshd_config.d/*.conf
pub fn is_sshd(path: &str) -> bool {
    let (name, parent, _) = name_and_parent(path);
    name == "sshd_config" || (parent == Some("sshd_config.d") && name.ends_with(".conf"))
}

/// A word-matcher hit read from a configuration file.
fn config_use(f: Finding, rule: &str) -> Finding {
    Finding {
        rule: rule.to_string(),
        evidence: Evidence::Config,
        ..f
    }
}

/// The text of a file that is valid UTF-8, without its BOM, and the BOM's length. `None` for any
/// other file: the scan reads such a file as Latin-1, whose offsets are not the file's.
fn utf8_body(bytes: &[u8]) -> Option<(&str, usize)> {
    let body = bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(bytes);
    Some((std::str::from_utf8(body).ok()?, bytes.len() - body.len()))
}

/// `nginx_directives` of a file's bytes, with spans that are offsets into the file as stored (the
/// BOM counted). `None` when the file is not UTF-8: it has no spans.
pub(crate) fn nginx_directives_in_file(
    bytes: &[u8],
) -> Option<(Vec<Directive>, Vec<Option<String>>, bool)> {
    let (text, bom) = utf8_body(bytes)?;
    let (mut d, names, stopped) = nginx_directives(text);
    for s in d.iter_mut().flat_map(|d| d.spans.iter_mut()) {
        *s = s.start + bom..s.end + bom;
    }
    Some((d, names, stopped))
}

/// `sshd_entries` of a file's bytes, with the same file offsets and the same `None`.
pub(crate) fn sshd_entries_in_file(bytes: &[u8]) -> Option<Vec<SshdEntry>> {
    let (text, bom) = utf8_body(bytes)?;
    let mut e = sshd_entries(text);
    for x in &mut e {
        x.span = x.span.start + bom..x.span.end + bom;
    }
    Some(e)
}

/// One directive: its words, the byte span of each word (a quoted word's span holds its quotes),
/// its line, and the index of the server block it sits in. The spans are offsets into the text
/// given to `nginx_directives`; `nginx_directives_in_file` gives byte offsets into the file as
/// stored.
pub(crate) struct Directive {
    pub words: Vec<String>,
    pub spans: Vec<std::ops::Range<usize>>,
    pub line: u32,
    pub server: Option<usize>,
}

/// Directives, the first `server_name` of each server block, and whether the read stopped at
/// `MAX_DEPTH`. One pass over the text.
pub(crate) fn nginx_directives(text: &str) -> (Vec<Directive>, Vec<Option<String>>, bool) {
    let (mut out, mut names): (_, Vec<Option<String>>) = (vec![], vec![]);
    let mut stack: Vec<Option<usize>> = vec![];
    let (mut words, mut word, mut line, mut start) = (vec![], None::<String>, 1, 1);
    let (mut spans, mut wstart, mut wend) = (vec![], 0, 0);
    let mut chars = text.char_indices();
    while let Some((i, c)) = chars.next() {
        // As in nginx, `#` starts a comment only at the start of a word.
        if (c == '#' && word.is_some())
            || !(matches!(c, '#' | ';' | '{' | '}') || c.is_whitespace())
        {
            if words.is_empty() && word.is_none() {
                start = line;
            }
            if word.is_none() {
                wstart = i;
            }
            let w = word.get_or_insert_with(String::new);
            wend = i + c.len_utf8();
            if c == '"' || c == '\'' {
                for (j, q) in chars.by_ref() {
                    wend = j + q.len_utf8();
                    line += u32::from(q == '\n');
                    if q == c {
                        break;
                    }
                    w.push(q);
                }
            } else {
                w.push(c);
            }
            continue;
        }
        if let Some(w) = word.take() {
            words.push(w);
            spans.push(wstart..wend);
        }
        match c {
            '\n' => line += 1,
            '#' => {
                chars.by_ref().find(|&(_, x)| x == '\n');
                line += 1;
            }
            ';' => {
                let server = stack.last().copied().flatten();
                if let (Some(i), [d, n, ..]) = (server, words.as_slice())
                    && d == "server_name"
                    && names[i].is_none()
                {
                    names[i] = Some(n.clone());
                }
                let words = std::mem::take(&mut words);
                let spans = std::mem::take(&mut spans);
                out.push(Directive {
                    words,
                    spans,
                    line: start,
                    server,
                });
            }
            '{' => {
                if stack.len() >= MAX_DEPTH {
                    return (out, names, true);
                }
                let server = if words == ["server"] {
                    names.push(None);
                    Some(names.len() - 1)
                } else {
                    stack.last().copied().flatten()
                };
                stack.push(server);
                words.clear();
                spans.clear();
            }
            '}' => {
                stack.pop();
                words.clear();
                spans.clear();
            }
            _ => {}
        }
    }
    (out, names, false)
}

/// `ssl_ecdh_curve` and `ssl_conf_command Groups` lists; `ssl_protocols` without TLS 1.3.
/// Every other directive goes to the word matcher.
pub fn nginx_findings(
    path: &str,
    text: &str,
    ont: &Ontology,
    policy: &Policy,
    min_category: u8,
) -> Outcome {
    let (directives, names, stopped) = nginx_directives(text);
    let words = Words::new(ont, false);
    let (mut out, mut unreadable) = (vec![], vec![]);
    if stopped {
        let why = format!("blocks nested deeper than {MAX_DEPTH}: the rest of the file not read");
        unreadable.push(why);
    }
    for d in directives {
        let at = At {
            path,
            line: d.line,
            function: d.server.map(|i| match &names[i] {
                Some(n) => format!("server {n}"),
                None => "server".to_string(),
            }),
            evidence: Evidence::Config,
            observers: TLS_LISTENER,
        };
        let w: Vec<&str> = d.words.iter().map(String::as_str).collect();
        if let ["include", pattern @ ..] = w.as_slice() {
            unreadable.push(format!(
                "include {}: not followed",
                bound(&pattern.join(" "))
            ));
        }
        let (matched, list) = match w.as_slice() {
            ["ssl_ecdh_curve", "auto"] => continue, // the library default, not a list
            ["ssl_ecdh_curve", rest @ ..] => ("ssl_ecdh_curve".to_string(), rest.join(" ")),
            ["ssl_conf_command", c @ ("Groups" | "Curves"), rest @ ..] => {
                (format!("ssl_conf_command {c}"), rest.join(" "))
            }
            ["ssl_protocols", rest @ ..] if !rest.contains(&"TLSv1.3") => {
                let v = CapabilityValue::ClassicalOnly;
                out.push(capability(
                    &at,
                    "tls-protocols",
                    "ssl_protocols",
                    v,
                    &rest.join(" "),
                ));
                continue;
            }
            // No pack rule reads this directive: the word matcher does, so nothing is skipped.
            [name, args @ ..] => {
                let hits = words.screen(path, &args.join(" "), d.line, at.function.as_deref());
                // `ssl_*` sets up nginx's listener; under `proxy_ssl_*` and the like it is a client.
                let observers = if name.starts_with("ssl_") {
                    TLS_LISTENER
                } else {
                    &[]
                };
                out.extend(hits.into_iter().map(|f| Finding {
                    observers: observers.to_vec(),
                    ..config_use(f, "nginx-config")
                }));
                continue;
            }
            [] => continue,
        };
        let groups: Vec<&str> = list.split(':').collect();
        let o = (ont, policy, min_category);
        out.extend(list_findings(
            &at,
            "tls-groups",
            &matched,
            &groups,
            &list,
            o,
        ));
    }
    Outcome {
        findings: out,
        unreadable,
    }
}

/// One `key value` line of an sshd file; `span` is the value as `sshd_findings` trims it, as byte
/// offsets into the text given to `sshd_entries` (`sshd_entries_in_file`: into the file as stored).
pub(crate) struct SshdEntry {
    pub line: u32,
    pub key: String,
    pub value: String,
    pub span: std::ops::Range<usize>,
}

/// The `key value` lines of an sshd file; a comment line has a key that starts with `#`.
pub(crate) fn sshd_entries(text: &str) -> Vec<SshdEntry> {
    let (mut out, mut base) = (vec![], 0);
    for (n, raw) in text.split_inclusive('\n').enumerate() {
        let start = base;
        base += raw.len();
        let l = raw.trim();
        let lead = start + raw.len() - raw.trim_start().len();
        let Some(k) = l.find(|c: char| c.is_whitespace() || c == '=') else {
            continue;
        };
        let sep = l[k..].chars().next().map_or(0, char::len_utf8);
        let value = &l[k + sep..];
        let pad = |c: char| c.is_whitespace() || c == '=' || c == '"';
        let v = value.trim_matches(pad);
        let from = lead + k + sep + (value.len() - value.trim_start_matches(pad).len());
        out.push(SshdEntry {
            line: n as u32 + 1,
            key: l[..k].to_string(),
            value: v.to_string(),
            span: from..from + v.len(),
        });
    }
    out
}

/// `KexAlgorithms` as one capability finding. Every other keyword goes to the word matcher; the
/// other `*Algorithms` lists name signature algorithms.
pub fn sshd_findings(
    path: &str,
    text: &str,
    ont: &Ontology,
    policy: &Policy,
    min_category: u8,
) -> Outcome {
    let words = Words::new(ont, false);
    let (mut out, mut unreadable) = (vec![], vec![]);
    for e in sshd_entries(text) {
        let (key, value) = (e.key.as_str(), e.value.as_str());
        if key.starts_with('#') {
            continue;
        }
        if key.eq_ignore_ascii_case("Include") {
            unreadable.push(format!("{key} {}: not followed", bound(value)));
        }
        let at = At {
            path,
            line: e.line,
            function: None,
            evidence: Evidence::Config,
            observers: SSH_SERVER,
        };
        // `+`, `-` and `^` edit the built-in default set, which the file does not show.
        let edits_default = value.starts_with(['+', '-', '^']);
        if key.eq_ignore_ascii_case("KexAlgorithms") {
            let list = value.trim_start_matches(['+', '-', '^']);
            let groups: Vec<&str> = list.split(',').collect();
            let o = (ont, policy, min_category);
            let mut f = list_findings(&at, "ssh-kex", "KexAlgorithms", &groups, value, o);
            if edits_default {
                f[0].capability = Some(CapabilityValue::Unknown);
            }
            if value.starts_with('-') {
                f.truncate(1); // removed names are not uses
            }
            out.extend(f);
        } else if !value.starts_with('-') {
            // Any other keyword goes to the word matcher, so nothing is skipped.
            let signature = key.to_ascii_lowercase().ends_with("algorithms");
            let hits = words.screen(path, value, at.line, None);
            out.extend(hits.into_iter().map(|f| match signature {
                true => Finding {
                    primitive: Primitive::Signature,
                    observers: SSH_SERVER.to_vec(),
                    ..config_use(f, "ssh-signature")
                },
                false => config_use(f, "ssh-config"),
            }));
        }
    }
    Outcome {
        findings: out,
        unreadable,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{CapabilityValue, Evidence, Kind, Observer, Primitive};

    fn nginx(text: &str) -> Vec<Finding> {
        let o = Ontology::embedded();
        nginx_findings("nginx.conf", text, &o, o.policy("nist").unwrap(), 1).findings
    }
    fn ssh(text: &str) -> Vec<Finding> {
        let o = Ontology::embedded();
        sshd_findings("sshd_config", text, &o, o.policy("nist").unwrap(), 1).findings
    }
    fn of(f: &[Finding], k: Kind) -> Vec<&Finding> {
        f.iter().filter(|f| f.kind == k).collect()
    }
    const BLOCK: &str = "server {\n  server_name a;\n  ssl_ecdh_curve LIST;\n}";

    #[test]
    fn nginx_group_list_is_one_finding() {
        let f = nginx(&BLOCK.replace("LIST", "X25519MLKEM768:X25519"));
        let c = of(&f, Kind::Capability);
        assert_eq!(c.len(), 1, "{f:?}");
        assert_eq!(c[0].capability, Some(CapabilityValue::PqOn));
        assert_eq!(c[0].rule, "tls-groups");
        assert_eq!(c[0].matched, "ssl_ecdh_curve");
        assert!(
            f.iter()
                .all(|x| x.observers == [Observer::Handshake, Observer::TlsProbe])
        );
        assert_eq!(c[0].function.as_deref(), Some("server a"));
        assert_eq!(
            c[0].capability_source.as_deref(),
            Some("X25519MLKEM768:X25519")
        );
        assert_eq!((c[0].line, c[0].evidence.clone()), (3, Evidence::Config));
        let p = of(&f, Kind::PqcUse);
        assert_eq!(p.len(), 1, "{f:?}");
        assert_eq!(p[0].algorithm.as_deref(), Some("X25519MLKEM768"));
        assert!(of(&f, Kind::LegacyUse).is_empty());
    }

    #[test]
    fn changing_the_list_keeps_rule_function_and_matched() {
        let a = nginx(&BLOCK.replace("LIST", "X25519MLKEM768:X25519"));
        let b = nginx(&BLOCK.replace("LIST", "X25519"));
        let (a, b) = (of(&a, Kind::Capability)[0], of(&b, Kind::Capability)[0]);
        assert_eq!(
            (&a.rule, &a.function, &a.matched),
            (&b.rule, &b.function, &b.matched)
        );
        assert_eq!(b.capability, Some(CapabilityValue::ClassicalOnly));
    }

    #[test]
    fn nginx_protocols() {
        let f = nginx("ssl_protocols TLSv1.2;");
        assert_eq!(f.len(), 1, "{f:?}");
        assert_eq!(f[0].capability, Some(CapabilityValue::ClassicalOnly));
        assert_eq!(
            (f[0].rule.as_str(), f[0].function.clone()),
            ("tls-protocols", None)
        );
        assert!(nginx("ssl_protocols TLSv1.2 TLSv1.3;").is_empty());
    }

    #[test]
    fn a_second_list_in_one_block_is_a_second_finding() {
        let f = nginx(
            "server {\n  ssl_ecdh_curve X25519;\n  ssl_conf_command Groups X25519:X25519MLKEM768;\n}",
        );
        let c = of(&f, Kind::Capability);
        assert_eq!(c.len(), 2, "{f:?}");
        assert_eq!(c[0].matched, "ssl_ecdh_curve");
        assert_eq!(c[1].matched, "ssl_conf_command Groups");
        assert_eq!(c[1].capability, Some(CapabilityValue::PqAvailable));
        assert_eq!(c[1].function.as_deref(), Some("server"));
    }

    #[test]
    fn nginx_reader_handles_comments_quotes_and_nesting() {
        let f = nginx(
            "# ssl_ecdh_curve X25519;\nhttp {\n server {\n  location / { ssl_ecdh_curve 'X25519'; }\n  server_name b c;\n }\n}\ninclude other.conf;",
        );
        assert_eq!(f.len(), 1, "{f:?}");
        assert_eq!(f[0].function.as_deref(), Some("server b"));
        assert_eq!(f[0].line, 4);
        assert!(nginx("ssl_ecdh_curve auto;").is_empty()); // not an explicit list
    }

    #[test]
    fn hash_inside_a_word_is_not_a_comment() {
        let f = nginx(
            "server {\n  server_name a;\n  error_page 404 /index.html#nf;\n  ssl_ecdh_curve X25519MLKEM768:X25519;\n}",
        );
        let c = of(&f, Kind::Capability);
        assert_eq!(c.len(), 1, "{f:?}");
        assert_eq!((c[0].rule.as_str(), c[0].line), ("tls-groups", 4));
        assert_eq!(c[0].function.as_deref(), Some("server a"));
    }

    #[test]
    fn nesting_past_the_limit_leaves_a_note() {
        let o = Ontology::embedded();
        let deep = format!("{}ssl_ecdh_curve X25519;", "a {".repeat(MAX_DEPTH + 1));
        let n = nginx_findings("nginx.conf", &deep, &o, o.policy("nist").unwrap(), 1);
        assert_eq!(
            n.unreadable,
            ["blocks nested deeper than 32: the rest of the file not read"]
        );
        let ok = format!("{}ssl_ecdh_curve X25519;", "a {".repeat(MAX_DEPTH));
        let n = nginx_findings("nginx.conf", &ok, &o, o.policy("nist").unwrap(), 1);
        assert!(n.unreadable.is_empty(), "{:?}", n.unreadable);
    }

    #[test]
    fn lower_case_des_in_a_directive_is_des() {
        let algs = |f: Vec<Finding>| -> Vec<String> {
            f.into_iter().filter_map(|x| x.algorithm).collect()
        };
        assert_eq!(algs(ssh("Ciphers des-cbc\n")), ["DES"]);
        assert_eq!(algs(nginx("ssl_ciphers des-cbc3-sha;")), ["DES"]);
    }

    #[test]
    fn a_long_include_pattern_is_cut() {
        let o = Ontology::embedded();
        let p = o.policy("nist").unwrap();
        let long = "é".repeat(5000);
        let n = nginx_findings("nginx.conf", &format!("include {long};"), &o, p, 1);
        let s = sshd_findings("sshd_config", &format!("Include {long}\n"), &o, p, 1);
        for u in [&n.unreadable[0], &s.unreadable[0]] {
            assert!(u.chars().count() < 260, "{} chars", u.chars().count());
            assert!(u.ends_with(": not followed"), "{u}");
        }
    }

    #[test]
    fn include_leaves_a_note_and_is_not_followed() {
        let o = Ontology::embedded();
        let p = o.policy("nist").unwrap();
        let n = nginx_findings("nginx.conf", "include snippets/*.conf;\n", &o, p, 1);
        assert_eq!(n.unreadable, ["include snippets/*.conf: not followed"]);
        let s = sshd_findings(
            "sshd_config",
            "Include /etc/ssh/sshd_config.d/*.conf\ninclude a.conf\n",
            &o,
            p,
            1,
        );
        assert_eq!(
            s.unreadable,
            [
                "Include /etc/ssh/sshd_config.d/*.conf: not followed",
                "include a.conf: not followed"
            ]
        );
    }

    #[test]
    fn sshd() {
        let f = ssh("# comment\nKexAlgorithms mlkem768x25519-sha256,curve25519-sha256\n");
        assert_eq!(f.len(), 2, "{f:?}");
        assert_eq!(f[0].capability, Some(CapabilityValue::PqOn));
        assert_eq!(
            (f[0].rule.as_str(), f[0].matched.as_str(), f[0].line),
            ("ssh-kex", "KexAlgorithms", 2)
        );
        assert_eq!(f[1].kind, Kind::PqcUse);
        assert!(f.iter().all(|x| x.observers == [Observer::SshProbe]));
        let f = ssh("KexAlgorithms sntrup761x25519-sha512,curve25519-sha256");
        assert_eq!(f.len(), 2, "{f:?}");
        assert_eq!(f[0].capability, Some(CapabilityValue::ClassicalOnly)); // not in either policy
        // A pre-standard name is a PQC use that no policy allows (spec, "Rules").
        assert_eq!(
            (f[1].kind.clone(), f[1].algorithm.as_deref()),
            (Kind::PqcUse, Some("sntrup761x25519-sha512"))
        );
        let f = ssh("HostKeyAlgorithms ssh-rsa");
        assert_eq!(f.len(), 1, "{f:?}");
        assert_eq!(f[0].kind, Kind::LegacyUse);
        assert_eq!(f[0].algorithm.as_deref(), Some("RSA"));
        assert_eq!(
            (f[0].primitive.clone(), f[0].evidence.clone()),
            (Primitive::Signature, Evidence::Config)
        );
        assert_eq!(f[0].observers, [Observer::SshProbe]);
        // A list that edits the default set cannot be read without the default.
        let f = ssh("KexAlgorithms -mlkem768x25519-sha256");
        assert_eq!(f.len(), 1, "{f:?}");
        assert_eq!(f[0].capability, Some(CapabilityValue::Unknown));
    }

    #[test]
    fn directives_no_pack_rule_reads_are_screened() {
        for (t, name) in [
            ("Ciphers aes128-ctr", "AES-128"),
            ("MACs hmac-sha1", "SHA-1"),
        ] {
            let f = ssh(t);
            assert_eq!(f.len(), 1, "{t}: {f:?}");
            assert_eq!(
                (&f[0].kind, f[0].matched.as_str()),
                (&Kind::LegacyUse, name),
                "{t}"
            );
            assert_eq!(
                (f[0].evidence.clone(), f[0].rule.as_str()),
                (Evidence::Config, "ssh-config")
            );
        }
        assert!(ssh("Ciphers -aes128-ctr").is_empty()); // removed from the default set
        let f = nginx("server {\n server_name a;\n ssl_ciphers ECDHE-RSA-AES128-GCM-SHA256;\n}");
        let names: Vec<_> = f.iter().map(|f| f.matched.as_str()).collect();
        assert_eq!(names, ["RSA", "AES-128"], "{f:?}");
        assert!(
            f.iter()
                .all(|f| f.kind == Kind::LegacyUse && f.evidence == Evidence::Config)
        );
        assert_eq!(f[0].function.as_deref(), Some("server a"));
        // nginx serves with `ssl_*`; with `proxy_ssl_*` it is the client, which no probe sees.
        assert!(
            f.iter()
                .all(|x| x.observers == [Observer::Handshake, Observer::TlsProbe])
        );
        let f = nginx("proxy_ssl_ciphers ECDHE-RSA-AES128-GCM-SHA256;");
        assert_eq!(f.len(), 2, "{f:?}");
        assert!(f.iter().all(|x| x.observers.is_empty()));
        assert!(nginx("listen 443 ssl;\nroot /var/www;").is_empty());
        assert!(ssh("PermitRootLogin no\nPort 22").is_empty());
        // A directive a pack rule reads is not screened again.
        assert_eq!(ssh("KexAlgorithms curve25519-sha256").len(), 1);
        assert_eq!(nginx("ssl_ecdh_curve X25519;").len(), 1);
    }

    #[test]
    fn file_names() {
        for p in [
            "nginx.conf",
            "etc/nginx-site.conf",
            "etc/nginx/x/y.conf",
            "a/sites-enabled/default",
            "a/sites-available/x",
            "a/conf.d/x.conf",
        ] {
            assert!(is_nginx(p), "{p}");
        }
        for p in ["a/conf.d/x.txt", "nginx/readme.md", "x.conf"] {
            assert!(!is_nginx(p), "{p}");
        }
        for p in [
            "sshd_config",
            "etc/ssh/sshd_config",
            "etc/ssh/sshd_config.d/10.conf",
        ] {
            assert!(is_sshd(p), "{p}");
        }
        assert!(!is_sshd("etc/ssh/ssh_config"));
    }

    #[test]
    fn nginx_word_spans_hold_quotes_in_crlf_and_nested_blocks() {
        let text = "http {\r\n\tserver {\r\n\t\tssl_ecdh_curve \"X25519:P-256\";\r\n\t}\r\n}";
        let (d, _, _) = nginx_directives(text);
        let d = d.iter().find(|d| d.words[0] == "ssl_ecdh_curve").unwrap();
        assert_eq!(d.spans.len(), d.words.len());
        assert_eq!(&text[d.spans[0].clone()], "ssl_ecdh_curve");
        assert_eq!(&text[d.spans[1].clone()], "\"X25519:P-256\"");
        let text = "a é;\nssl_protocols TLSv1.2 TLSv1.1;";
        let (d, _, _) = nginx_directives(text);
        assert_eq!(&text[d[1].spans[2].clone()], "TLSv1.1");
    }

    #[test]
    fn sshd_value_spans_follow_the_trimmed_value() {
        for text in [
            "KexAlgorithms=a,b",
            "KexAlgorithms \"a,b\"",
            "  KexAlgorithms   a,b  \r\n",
            "# c\r\nKexAlgorithms a,b\r\nX y\r\n",
        ] {
            let e = sshd_entries(text);
            let k = e.iter().find(|e| e.key == "KexAlgorithms").unwrap();
            assert_eq!(&text[k.span.clone()], "a,b", "{text:?}");
            assert_eq!(k.value, "a,b");
        }
        let e = sshd_entries("# c\r\nKexAlgorithms a,b\r\n");
        assert_eq!(e.iter().find(|e| e.key == "KexAlgorithms").unwrap().line, 2);
    }

    #[test]
    fn file_spans_are_offsets_into_the_bytes_as_stored() {
        let bom = "\u{feff}";
        let nginx_file = format!("{bom}server {{\r\n\tssl_ecdh_curve \"X25519\";\r\n}}");
        let (d, _, _) = nginx_directives_in_file(nginx_file.as_bytes()).unwrap();
        let d = d.iter().find(|d| d.words[0] == "ssl_ecdh_curve").unwrap();
        assert_eq!(&nginx_file.as_bytes()[d.spans[1].clone()], b"\"X25519\"");
        let sshd_file = format!("{bom}# c\r\nKexAlgorithms a,b\r\n");
        let e = sshd_entries_in_file(sshd_file.as_bytes()).unwrap();
        let k = e.iter().find(|e| e.key == "KexAlgorithms").unwrap();
        assert_eq!(&sshd_file.as_bytes()[k.span.clone()], b"a,b");
    }

    #[test]
    fn a_file_that_is_not_utf8_has_no_spans() {
        let bytes = b"ssl_ecdh_curve X25519; # caf\xe9\n";
        assert!(nginx_directives_in_file(bytes).is_none());
        assert!(sshd_entries_in_file(b"KexAlgorithms a,b # \xe9\n").is_none());
        // The findings are still read, from the Latin-1 text, and carry no offsets.
        let o = Ontology::embedded();
        let text = crate::scan::screen::decode(bytes).unwrap();
        let f = nginx_findings("nginx.conf", &text, &o, o.policy("nist").unwrap(), 1).findings;
        assert!(!f.is_empty());
    }

    #[test]
    fn hostile_input_stays_linear_and_does_not_panic() {
        let t = std::time::Instant::now();
        for s in [
            "{".repeat(100_000),
            "}".repeat(100_000),
            "server {".repeat(20_000),
            format!("ssl_ecdh_curve {};", "X25519:".repeat(20_000)),
            "\"".repeat(100_001),
            "é\u{0}#;'".repeat(20_000),
        ] {
            nginx(&s);
            ssh(&s);
        }
        ssh(&format!("KexAlgorithms {}", "a,".repeat(50_000)));
        // Generous on purpose: it only has to catch a quadratic blow-up, not measure speed.
        assert!(t.elapsed().as_secs() < 5);
    }
}
