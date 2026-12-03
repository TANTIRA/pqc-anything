//! The codemods of `fix`. Each one is a pure function of the finding, the file text, the scan
//! result and the policy's minimum category. Each gives one insertion and removes nothing, so the
//! classical entry stays beside the new one.

use crate::model::{CapabilityValue, Finding, Kind};
use crate::ontology::Ontology;
use crate::scan::ScanResult;
use crate::scan::config_packs::{Directive, is_nginx, is_sshd, nginx_directives, sshd_entries};
use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Codemod {
    NginxGroups,
    NginxProtocols,
    SshdKex,
}

/// One insertion; `adds` is the ontology name of the group added (None for nginx-protocols).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Edit {
    pub at: usize,
    pub insert: String,
    pub adds: Option<String>,
}

pub struct Context<'a> {
    pub scan: &'a ScanResult,
    pub ont: &'a Ontology,
    pub min_category: u8,
}

/// Which codemod acts on this finding, by rule, path and the setting's name.
pub fn codemod_for(f: &Finding) -> Option<Codemod> {
    if f.kind != Kind::Capability {
        return None;
    }
    match (f.rule.as_str(), f.matched.as_str()) {
        (
            "tls-groups",
            "ssl_ecdh_curve" | "ssl_conf_command Groups" | "ssl_conf_command Curves",
        ) if is_nginx(&f.path) => Some(Codemod::NginxGroups),
        ("tls-protocols", "ssl_protocols") if is_nginx(&f.path) => Some(Codemod::NginxProtocols),
        ("ssh-kex", _) if is_sshd(&f.path) => Some(Codemod::SshdKex),
        _ => None,
    }
}

pub fn name(c: Codemod) -> &'static str {
    match c {
        Codemod::NginxGroups => "nginx-groups",
        Codemod::NginxProtocols => "nginx-protocols",
        Codemod::SshdKex => "sshd-kex",
    }
}

/// (as written in this syntax, ontology name): the first candidate whose category reaches the
/// minimum.
pub fn group_for(
    c: Codemod,
    ont: &Ontology,
    min_category: u8,
) -> Option<(&'static str, &'static str)> {
    let candidates: &[(&str, &str)] = match c {
        Codemod::NginxGroups => &[
            ("X25519MLKEM768", "X25519MLKEM768"),
            ("MLKEM1024", "ML-KEM-1024"),
        ],
        Codemod::SshdKex => &[("mlkem768x25519-sha256", "mlkem768x25519-sha256")],
        Codemod::NginxProtocols => &[],
    };
    candidates.iter().copied().find(|(_, o)| {
        ont.algorithm(o)
            .and_then(|a| a.category)
            .is_some_and(|k| k >= min_category)
    })
}

/// nginx and sshd versions live outside the repository, so these two codemods warn.
pub fn warning(c: Codemod) -> Option<&'static str> {
    match c {
        Codemod::NginxGroups | Codemod::NginxProtocols => Some(
            "run `nginx -t` before a reload: an older OpenSSL or nginx refuses a name it does not know",
        ),
        Codemod::SshdKex => {
            Some("run `sshd -t` before a reload: an older OpenSSH refuses a name it does not know")
        }
    }
}

pub fn apply(text: &str, e: &Edit) -> String {
    let mut s = String::with_capacity(text.len() + e.insert.len());
    s.push_str(&text[..e.at]);
    s.push_str(&e.insert);
    s.push_str(&text[e.at..]);
    s
}

/// Ok(None): nothing to fix. Err: why the codemod refuses.
pub fn edit(c: Codemod, f: &Finding, text: &str, cx: &Context) -> Result<Option<Edit>, String> {
    let source = f.capability_source.as_deref().unwrap_or("");
    match c {
        Codemod::SshdKex => sshd_kex(f, text, source, cx),
        Codemod::NginxGroups => nginx_groups(f, text, source, cx),
        Codemod::NginxProtocols => nginx_protocols(f, text, source),
    }
}

/// The capability of a group list: Err when the tool cannot read it, Ok(true) when it already
/// offers a PQC group.
fn already_offers_pqc(f: &Finding) -> Result<bool, String> {
    match f.capability {
        Some(CapabilityValue::PqOn | CapabilityValue::PqAvailable) => Ok(true),
        Some(CapabilityValue::ClassicalOnly) => Ok(false),
        _ => Err("the list holds a name the tool cannot read: edit it by hand".to_string()),
    }
}

/// The group to add, or Err naming the minimum; Ok(None) when the list holds it already.
fn pick(
    c: Codemod,
    list: &str,
    sep: char,
    cx: &Context,
) -> Result<Option<(&'static str, &'static str)>, String> {
    let Some((written, ont_name)) = group_for(c, cx.ont, cx.min_category) else {
        return Err(format!(
            "no post-quantum group this codemod can add reaches the minimum category {}",
            cx.min_category
        ));
    };
    let held = list
        .split(sep)
        .any(|g| cx.ont.algorithm(g).is_some_and(|a| a.name == ont_name));
    Ok((!held).then_some((written, ont_name)))
}

/// The directive on the finding's line whose setting name is `finding.matched` and whose list as
/// written is `source`: its words and their spans. Exactly one must match.
fn nginx_place(f: &Finding, text: &str, source: &str) -> Result<(usize, Directive), String> {
    let k = f.matched.split(' ').count();
    let (directives, _, _) = nginx_directives(text);
    let mut hits: Vec<_> = directives
        .into_iter()
        .filter(|d| {
            d.line == f.line
                && d.words.len() >= k
                && d.words[..k].join(" ") == f.matched
                && d.words[k..].join(" ") == source
        })
        .collect();
    match hits.len() {
        1 => {
            let d = hits.remove(0);
            Ok((k, d))
        }
        0 => Err(format!(
            "no `{}` with this list on line {}: the file changed since the scan",
            f.matched, f.line
        )),
        n => Err(format!(
            "ambiguous: {n} places on line {} match `{}`: edit by hand",
            f.line, f.matched
        )),
    }
}

fn nginx_groups(
    f: &Finding,
    text: &str,
    source: &str,
    cx: &Context,
) -> Result<Option<Edit>, String> {
    if already_offers_pqc(f)? {
        return Ok(None);
    }
    let (k, Directive { words, spans, .. }) = nginx_place(f, text, source)?;
    if words.len() != k + 1 {
        return Err("the list is split over several words: edit it by hand".to_string());
    }
    let list = &words[k];
    if list.contains('/') || list.split(':').any(|g| g.starts_with(['*', '?', '-'])) {
        return Err("the list uses the OpenSSL 3.5 tuple syntax: edit it by hand".to_string());
    }
    let Some((written, ont_name)) = pick(Codemod::NginxGroups, list, ':', cx)? else {
        return Ok(None);
    };
    let span = &spans[k];
    let raw = &text[span.clone()];
    let at = match raw.chars().next() {
        Some(q @ ('"' | '\'')) => {
            let inner = raw.len() >= 2 && raw.ends_with(q) && raw[1..raw.len() - 1] == *list;
            if !inner {
                return Err("the list is quoted in a way the codemod does not read".to_string());
            }
            span.start + 1
        }
        _ if raw == list => span.start,
        _ => return Err("the list is quoted in a way the codemod does not read".to_string()),
    };
    Ok(Some(Edit {
        at,
        insert: format!("{written}:"),
        adds: Some(ont_name.to_string()),
    }))
}

fn nginx_protocols(f: &Finding, text: &str, source: &str) -> Result<Option<Edit>, String> {
    let (_, Directive { spans, .. }) = nginx_place(f, text, source)?;
    let end = spans.last().expect("a directive has a name").end;
    Ok(Some(Edit {
        at: end,
        insert: " TLSv1.3".to_string(),
        adds: None,
    }))
}

fn sshd_kex(f: &Finding, text: &str, source: &str, cx: &Context) -> Result<Option<Edit>, String> {
    if source.starts_with(['+', '-', '^']) {
        return Err(
            "the value edits the built-in default list, which the file does not show: edit it by hand"
                .to_string(),
        );
    }
    if already_offers_pqc(f)? {
        return Ok(None);
    }
    let hits: Vec<_> = sshd_entries(text)
        .into_iter()
        .filter(|e| {
            e.line == f.line && e.key.eq_ignore_ascii_case("KexAlgorithms") && e.value == source
        })
        .collect();
    let [e] = hits.as_slice() else {
        return Err(format!(
            "no KexAlgorithms with this value on line {}: the file changed since the scan",
            f.line
        ));
    };
    let Some((written, ont_name)) = pick(Codemod::SshdKex, &e.value, ',', cx)? else {
        return Ok(None);
    };
    Ok(Some(Edit {
        at: e.span.start,
        insert: format!("{written},"),
        adds: Some(ont_name.to_string()),
    }))
}
