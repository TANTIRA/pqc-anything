//! The codemods of `fix`. Each one is a pure function of the finding, the file text, the scan
//! result and the policy's minimum category. Each gives one insertion and removes nothing, so the
//! classical entry stays beside the new one.

use crate::lang::{Arg, extract, lang_of};
use crate::model::{CapabilityValue, Finding, Kind};
use crate::ontology::Ontology;
use crate::rules::Lang;
use crate::scan::ScanResult;
use crate::scan::config_packs::{
    Directive, is_nginx, is_sshd, nginx_directives_in_file, sshd_entries_in_file,
};
use crate::scan::groups::NODE_TLS_CALLS;
use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Codemod {
    NginxGroups,
    NginxProtocols,
    SshdKex,
    GoCurvePreferences,
    NodeEcdhCurve,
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
        ("tls-groups", "CurvePreferences") if lang_of(&f.path) == Some(Lang::Go) => {
            Some(Codemod::GoCurvePreferences)
        }
        ("tls-groups", "ecdhCurve")
            if matches!(lang_of(&f.path), Some(Lang::JavaScript | Lang::TypeScript)) =>
        {
            Some(Codemod::NodeEcdhCurve)
        }
        _ => None,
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
        Codemod::NginxGroups | Codemod::NodeEcdhCurve => &[
            ("X25519MLKEM768", "X25519MLKEM768"),
            ("MLKEM1024", "ML-KEM-1024"),
        ],
        Codemod::SshdKex => &[("mlkem768x25519-sha256", "mlkem768x25519-sha256")],
        Codemod::GoCurvePreferences => &[("X25519MLKEM768", "X25519MLKEM768")],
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
        Codemod::GoCurvePreferences | Codemod::NodeEcdhCurve => None,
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
        Codemod::GoCurvePreferences => go_curves(f, text, source, cx),
        Codemod::NodeEcdhCurve => node_ecdh_curve(f, text, source, cx),
    }
}

/// The capability of a group list: Err when the tool cannot read it, Ok(true) when it already
/// offers a PQC group.
fn already_offers_pqc(f: &Finding) -> Result<bool, String> {
    match f.capability {
        Some(CapabilityValue::PqOn | CapabilityValue::PqAvailable) => Ok(true),
        Some(CapabilityValue::ClassicalOnly) => Ok(false),
        _ => Err("the list holds a name the tool cannot read; edit it by hand".to_string()),
    }
}

/// The group to add, or Err naming the minimum; Err when the list holds it already, which is no fix: the finding is open.
fn pick(
    c: Codemod,
    list: &str,
    sep: &str,
    cx: &Context,
) -> Result<(&'static str, &'static str), String> {
    let Some((written, ont_name)) = group_for(c, cx.ont, cx.min_category) else {
        return Err(format!(
            "no post-quantum group this codemod can add reaches the minimum category {}; edit the list by hand",
            cx.min_category
        ));
    };
    let held = list
        .split(sep)
        .any(|g| cx.ont.algorithm(g).is_some_and(|a| a.name == ont_name));
    if held {
        return Err(format!(
            "the list already offers {ont_name} and the policy does not count it (a hybrid group under `hybrid: ask` or `deny`, or below the minimum category); decide by hand"
        ));
    }
    Ok((written, ont_name))
}

/// The directive on the finding's line whose setting name is `finding.matched` and whose list as
/// written is `source`: its words and their spans. Exactly one must match.
fn nginx_place(f: &Finding, text: &str, source: &str) -> Result<(usize, Directive), String> {
    let k = f.matched.split(' ').count();
    let (directives, _, _) = nginx_directives_in_file(text);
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
            "no `{}` with this list on line {}: the file changed since the scan; edit it by hand",
            f.matched, f.line
        )),
        n => Err(format!(
            "ambiguous: {n} places on line {} match `{}`; edit by hand",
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
        return Err("the list is split over several words; edit it by hand".to_string());
    }
    let list = &words[k];
    if list.contains('/') || list.split(':').any(|g| g.starts_with(['*', '?', '-'])) {
        return Err("the list uses the OpenSSL 3.5 tuple syntax; edit it by hand".to_string());
    }
    let (written, ont_name) = pick(Codemod::NginxGroups, list, ":", cx)?;
    let span = &spans[k];
    let raw = &text[span.clone()];
    let at = match raw.chars().next() {
        Some(q @ ('"' | '\'')) => {
            let inner = raw.len() >= 2 && raw.ends_with(q) && raw[1..raw.len() - 1] == *list;
            if !inner {
                return Err(
                    "the list is quoted in a way the codemod does not read; edit it by hand"
                        .to_string(),
                );
            }
            span.start + 1
        }
        _ if raw == list => span.start,
        _ => {
            return Err(
                "the list is quoted in a way the codemod does not read; edit it by hand"
                    .to_string(),
            );
        }
    };
    Ok(Some(Edit {
        at,
        insert: format!("{written}:"),
        adds: Some(ont_name.to_string()),
    }))
}

fn nginx_protocols(f: &Finding, text: &str, source: &str) -> Result<Option<Edit>, String> {
    let (_, Directive { spans, .. }) = nginx_place(f, text, source)?;
    let end = spans
        .last()
        .map(|s| s.end)
        .ok_or("the directive has no word the codemod can read; edit it by hand")?;
    Ok(Some(Edit {
        at: end,
        insert: " TLSv1.3".to_string(),
        adds: None,
    }))
}

fn sshd_kex(f: &Finding, text: &str, source: &str, cx: &Context) -> Result<Option<Edit>, String> {
    if source.starts_with(['+', '-', '^']) {
        return Err(
            "the value edits the built-in default list, which the file does not show; edit it by hand"
                .to_string(),
        );
    }
    if already_offers_pqc(f)? {
        return Ok(None);
    }
    let hits: Vec<_> = sshd_entries_in_file(text)
        .into_iter()
        .filter(|e| {
            e.line == f.line && e.key.eq_ignore_ascii_case("KexAlgorithms") && e.value == source
        })
        .collect();
    let [e] = hits.as_slice() else {
        return Err(format!(
            "no KexAlgorithms with this value on line {}: the file changed since the scan; edit it by hand",
            f.line
        ));
    };
    let (written, ont_name) = pick(Codemod::SshdKex, &e.value, ",", cx)?;
    Ok(Some(Edit {
        at: e.span.start,
        insert: format!("{written},"),
        adds: Some(ont_name.to_string()),
    }))
}

fn dir_of(path: &str) -> &str {
    path.rsplit_once('/').map_or("", |(d, _)| d)
}

/// Whether the nearest directory at or above `file` that holds a `rule` finding (`stack-go` or
/// `stack-node`) has one that says the toolchain offers PQC groups.
fn toolchain_knows(cx: &Context, rule: &str, file: &str) -> bool {
    let dir = dir_of(file);
    let above = |d: &str| d.is_empty() || dir == d || dir.starts_with(&format!("{d}/"));
    let found: Vec<_> = cx
        .scan
        .findings
        .iter()
        .filter(|s| s.rule == rule && above(dir_of(&s.path)))
        .collect();
    let Some(nearest) = found.iter().map(|s| dir_of(&s.path).len()).max() else {
        return false;
    };
    found.iter().any(|s| {
        dir_of(&s.path).len() == nearest
            && matches!(
                s.capability,
                Some(CapabilityValue::PqOn | CapabilityValue::PqAvailable)
            )
    })
}

/// The Go names of a `CurvePreferences` list as the scan joins them, e.g. "X25519, CurveP256".
fn go_list(v: &Arg) -> Option<String> {
    let Arg::List(items) = v else { return None };
    let names: Vec<&str> = items
        .iter()
        .map(|a| match a {
            Arg::Name(n) => n.strip_prefix("crypto/tls.").unwrap_or(""),
            _ => "",
        })
        .collect();
    Some(names.join(", "))
}

fn go_curves(f: &Finding, text: &str, source: &str, cx: &Context) -> Result<Option<Edit>, String> {
    if already_offers_pqc(f)? {
        return Ok(None);
    }
    let facts = extract(Lang::Go, text.as_bytes());
    let hits: Vec<_> = facts
        .fields
        .iter()
        .filter(|x| {
            x.name == "crypto/tls.Config.CurvePreferences"
                && x.line == f.line
                && go_list(&x.value).as_deref() == Some(source)
        })
        .collect();
    let field = match hits.as_slice() {
        [one] => one,
        [] => {
            return Err(format!(
                "no CurvePreferences with this list on line {}: the file changed since the scan; edit it by hand",
                f.line
            ));
        }
        many => {
            return Err(format!(
                "ambiguous: {} places on line {} match CurvePreferences; edit by hand",
                many.len(),
                f.line
            ));
        }
    };
    let (written, ont_name) = pick(Codemod::GoCurvePreferences, source, ", ", cx)?;
    if !toolchain_knows(cx, "stack-go", &f.path) {
        return Err(format!(
            "the Go toolchain may not know tls.{written}; raise the `go` directive in go.mod to 1.24 first"
        ));
    }
    let open = field.span.start
        + text[field.span.clone()]
            .find('{')
            .ok_or("the list has no braces the codemod can read; edit it by hand")?
        + 1;
    let first = open + (text.len() - open - text[open..].trim_start().len());
    if text[first..].starts_with('/') {
        return Err("comment before the first element; edit the list by hand".to_string());
    }
    let elem = &text[first..];
    let elem = &elem[..elem
        .find(|c: char| !(c.is_alphanumeric() || c == '_' || c == '.'))
        .unwrap_or(elem.len())];
    let pkg = match elem.rsplit_once('.') {
        Some((p, _)) if !p.is_empty() && !p.contains('.') => p,
        _ => {
            return Err(
                "the first element is not written as `package.Name`; edit the list by hand"
                    .to_string(),
            );
        }
    };
    let gap = &text[open..first];
    let insert = if let Some(nl) = gap.rfind('\n') {
        let eol = if gap.contains("\r\n") { "\r\n" } else { "\n" };
        let indent = &gap[nl + 1..];
        format!("{pkg}.{written},{eol}{indent}")
    } else {
        format!("{pkg}.{written}, ")
    };
    Ok(Some(Edit {
        at: first,
        insert,
        adds: Some(ont_name.to_string()),
    }))
}

/// True when the literal at `start` is the value of an `ecdhCurve` key.
fn is_ecdh_value(text: &str, start: usize) -> bool {
    let before = text[..start].trim_end();
    let Some(before) = before.strip_suffix(':') else {
        return false;
    };
    let before = before.trim_end().trim_end_matches(['\'', '"', '`']);
    before
        .strip_suffix("ecdhCurve")
        .is_some_and(|rest| !rest.ends_with(|c: char| c.is_alphanumeric() || c == '_' || c == '$'))
}

fn node_ecdh_curve(
    f: &Finding,
    text: &str,
    source: &str,
    cx: &Context,
) -> Result<Option<Edit>, String> {
    if already_offers_pqc(f)? {
        return Ok(None);
    }
    let lang = lang_of(&f.path).ok_or("not a JavaScript or TypeScript file; edit it by hand")?;
    let facts = extract(lang, text.as_bytes());
    let mut lits = vec![];
    for u in facts
        .uses
        .iter()
        .filter(|u| u.line == f.line && NODE_TLS_CALLS.contains(&u.symbol.as_str()))
    {
        for s in &facts.strings {
            let inside = u.span.start <= s.span.start && s.span.end <= u.span.end;
            if inside
                && s.value == source
                && is_ecdh_value(text, s.span.start)
                && !lits.contains(&s.span)
            {
                lits.push(s.span.clone());
            }
        }
    }
    let [span] = lits.as_slice() else {
        return Err(match lits.len() {
            0 => format!(
                "no ecdhCurve literal with this value in the call on line {}: the file changed since the scan; edit it by hand",
                f.line
            ),
            n => format!(
                "ambiguous: {n} ecdhCurve literals with this value in the call on line {}; edit by hand",
                f.line
            ),
        });
    };
    let (written, ont_name) = pick(Codemod::NodeEcdhCurve, source, ":", cx)?;
    if !toolchain_knows(cx, "stack-node", &f.path) {
        return Err(format!(
            "Node may not know {written}; raise Node to 22.20 or 24.5 (or newer) first, and say so in .nvmrc, engines.node or the Dockerfile"
        ));
    }
    let raw = &text[span.clone()];
    let q = raw.chars().next().filter(|c| matches!(c, '\'' | '"' | '`'));
    if q.is_none_or(|q| raw.len() < 2 || !raw.ends_with(q)) {
        return Err("the value is not a plain string literal; edit it by hand".to_string());
    }
    Ok(Some(Edit {
        at: span.start + 1,
        insert: format!("{written}:"),
        adds: Some(ont_name.to_string()),
    }))
}
