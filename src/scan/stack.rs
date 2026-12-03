//! Capability findings for the default key exchange of each TLS and SSH stack a repository pins.
//! `data/stacks.yaml` holds the group list of each stack version; the value of a finding is
//! `value_of_list` of that list, so the policy and the minimum category apply here too.
use crate::model::{CapabilityValue, Evidence, Finding};
use crate::ontology::{Ontology, Policy};
use crate::scan::groups::{At, capability, value_of_list};
use crate::scan::screen::decode;
use crate::tree::{EntryKind, SIZE_CAP, Tree};
use serde::Deserialize;
use std::collections::HashMap;

/// major, minor, patch.
type Ver = [u32; 3];

/// One row of a versioned table. Which fields are set depends on the table.
#[derive(Debug, Deserialize)]
pub struct Row {
    pub from: String,
    #[serde(default)]
    pub before: Option<String>,
    #[serde(default)]
    pub variant: Option<String>,
    #[serde(default)]
    pub groups: Vec<String>,
    #[serde(default)]
    pub openssl: Option<String>,
    pub source: String,
}

#[derive(Debug, Deserialize)]
pub struct Image {
    pub image: String,
    pub tags: Vec<String>,
    pub openssl: String,
    pub source: String,
}

#[derive(Debug, Deserialize)]
pub struct Stacks {
    pub go: Vec<Row>,
    pub rustls: Vec<Row>,
    pub openssl: Vec<Row>,
    pub node: Vec<Row>,
    pub images: Vec<Image>,
    pub openssh: Vec<Row>,
}

impl Stacks {
    pub fn embedded() -> Stacks {
        serde_yaml_ng::from_str(include_str!("../../data/stacks.yaml"))
            .expect("embedded stacks parse")
    }
}

/// `1.24`, `22`, `22.x`, `3.5.10-r0`, `10.0_p1-r7`. A part that is missing or `x` becomes `fill`:
/// `u32::MAX` for a version read from a repository (`22` means the newest 22), 0 for a table bound.
/// `strip` lists prefix characters to accept. A range, or text that is not a version, gives `None`.
fn version(s: &str, strip: &[char], fill: u32) -> Option<Ver> {
    let s = s.trim().trim_start_matches(|c| strip.contains(&c));
    if s.contains(|c: char| c.is_whitespace() || "|<>,".contains(c)) {
        return None;
    }
    let mut v = [fill; 3];
    for (i, part) in s.split('.').take(3).enumerate() {
        if i > 0 && matches!(part, "x" | "X" | "*") {
            break;
        }
        let digits: String = part.chars().take_while(char::is_ascii_digit).collect();
        v[i] = digits.parse().ok()?;
        if digits.len() < part.len() {
            break; // `2p1-2`: the rest is not a version part
        }
    }
    Some(v)
}

/// The row that holds for `v` with the newest `from`.
fn pick<'a>(rows: &'a [Row], v: Ver, variant: Option<&str>) -> Option<&'a Row> {
    let bound = |s: &str| version(s, &[], 0);
    rows.iter()
        .filter(|r| variant.is_none_or(|x| r.variant.as_deref() == Some(x)))
        .filter(|r| bound(&r.from).is_some_and(|f| f <= v))
        .filter(|r| {
            r.before
                .as_deref()
                .is_none_or(|b| bound(b).is_some_and(|b| v < b))
        })
        .max_by_key(|r| bound(&r.from))
}

/// At most 200 characters, cut at a character boundary: the text comes from a scanned file.
fn bound(s: &str) -> String {
    s.chars().take(200).collect()
}

struct Ctx<'a> {
    t: &'a Stacks,
    ont: &'a Ontology,
    policy: &'a Policy,
    min: u8,
}

impl Ctx<'_> {
    fn value(&self, groups: Option<&[String]>) -> CapabilityValue {
        let Some(g) = groups else {
            return CapabilityValue::Unknown;
        };
        let g: Vec<&str> = g.iter().map(String::as_str).collect();
        value_of_list(&g, self.ont, self.policy, self.min)
    }

    /// The default group list of an OpenSSL version such as `3.5.10`.
    fn openssl(&self, v: &str) -> Option<&[String]> {
        let row = pick(&self.t.openssl, version(v, &[], u32::MAX)?, None)?;
        Some(&row.groups)
    }

    /// The value for the OpenSSL a Node version bundles.
    fn node(&self, v: Option<Ver>) -> CapabilityValue {
        let row = v.and_then(|v| pick(&self.t.node, v, None));
        self.value(
            row.and_then(|r| r.openssl.as_deref())
                .and_then(|o| self.openssl(o)),
        )
    }

    fn finding(
        &self,
        stack: &str,
        (path, line): (&str, u32),
        value: CapabilityValue,
        source: &str,
    ) -> Finding {
        let at = At {
            path,
            line,
            function: None,
            evidence: Evidence::Config,
        };
        capability(&at, &format!("stack-{stack}"), stack, value, &bound(source))
    }
}

fn file_name(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

fn dir_of(path: &str) -> &str {
    path.rsplit_once('/').map_or("", |(d, _)| d)
}

fn is_dockerfile(name: &str) -> bool {
    name == "Containerfile"
        || name == "Dockerfile"
        || name.starts_with("Dockerfile.")
        || name.ends_with(".Dockerfile")
        || name.ends_with(".dockerfile")
}

pub fn stack_findings(
    tree: &dyn Tree,
    uses_go_tls: bool,
    ont: &Ontology,
    policy: &Policy,
    min_category: u8,
) -> Vec<Finding> {
    let t = Stacks::embedded();
    let cx = Ctx {
        t: &t,
        ont,
        policy,
        min: min_category,
    };
    let (mut out, mut roots, mut docker_env) = (vec![], vec![], vec![]);
    for e in tree.entries() {
        let name = file_name(&e.path);
        let wanted = matches!(
            name,
            "go.mod" | "go.work" | "Cargo.toml" | ".nvmrc" | "package.json"
        ) || is_dockerfile(name);
        if !wanted || e.kind != EntryKind::File || e.size > SIZE_CAP {
            continue;
        }
        let Some(text) = tree.read(&e.path).ok().and_then(|b| decode(&b)) else {
            continue;
        };
        match name {
            "go.mod" | "go.work" => roots.push(go_root(&e.path, &text)),
            "Cargo.toml" => out.extend(rustls(&cx, &e.path, &text)),
            ".nvmrc" => out.extend(nvmrc(&cx, &e.path, &text)),
            "package.json" => out.extend(engines_node(&cx, &e.path, &text)),
            _ => {
                let (found, env) = dockerfile(&cx, &e.path, &text);
                out.extend(found);
                docker_env.extend(env);
            }
        }
    }
    if uses_go_tls {
        out.extend(go_findings(&cx, tree, roots, &docker_env));
    }
    out
}

struct Setting {
    key: String,
    val: String,
    path: String,
    line: u32,
    text: String,
}

struct GoRoot {
    dir: String,
    work: bool,
    path: String,
    line: u32,
    /// The `go` line as read.
    text: String,
    ver: Option<Ver>,
    settings: Vec<Setting>,
}

/// `key=value` of a GODEBUG setting, read at `line` of `path`.
fn setting(kv: &str, path: &str, line: u32, text: &str) -> Option<Setting> {
    let (k, v) = kv.split_once('=')?;
    Some(Setting {
        key: k.trim().to_string(),
        val: v.trim().trim_matches('"').to_string(),
        path: path.to_string(),
        line,
        text: text.to_string(),
    })
}

/// The `go` line and the `godebug` lines of a go.mod or go.work file.
fn go_root(path: &str, text: &str) -> GoRoot {
    let mut r = GoRoot {
        dir: dir_of(path).to_string(),
        work: file_name(path) == "go.work",
        path: path.to_string(),
        line: 1,
        text: "no go directive".to_string(),
        ver: None,
        settings: vec![],
    };
    let (mut in_block, mut seen_go) = (false, false);
    for (i, raw) in text.lines().enumerate() {
        let n = i as u32 + 1;
        let l = raw.split("//").next().unwrap_or("").trim();
        if in_block {
            if l == ")" {
                in_block = false;
            } else {
                r.settings.extend(setting(l, path, n, l));
            }
        } else if l.strip_prefix("godebug").map(str::trim) == Some("(") {
            in_block = true;
        } else if let Some(kv) = l.strip_prefix("godebug ") {
            r.settings.extend(setting(kv, path, n, l));
        } else if let (Some(v), false) = (l.strip_prefix("go "), seen_go) {
            (seen_go, r.line, r.text) = (true, n, l.to_string());
            r.ver = version(v, &[], u32::MAX);
        }
    }
    r
}

/// The `//go:debug` lines before the package clause of a main package.
fn go_debug_lines(path: &str, text: &str) -> Vec<Setting> {
    let mut found = vec![];
    for (i, raw) in text.lines().enumerate() {
        let l = raw.trim();
        if let Some(rest) = l.strip_prefix("//go:debug ") {
            let kv = rest.split_whitespace().next().unwrap_or("");
            found.extend(setting(kv, path, i as u32 + 1, l));
        } else if let Some(name) = l.strip_prefix("package ") {
            return if name.trim() == "main" { found } else { vec![] };
        } else if !(l.is_empty()
            || l.starts_with("//")
            || l.starts_with("/*")
            || l.starts_with('*'))
        {
            break;
        }
    }
    vec![]
}

fn covers(dir: &str, below: &str) -> bool {
    dir.is_empty() || below == dir || below.strip_prefix(dir).is_some_and(|r| r.starts_with('/'))
}

/// One finding for each go.work file, and for each go.mod file that no go.work file covers.
/// shortcut: a Dockerfile's `ENV GODEBUG` applies to every module, and a go.work file is always
/// taken as in use (GOWORK=off is not read); narrow both if a repository needs it.
fn go_findings(
    cx: &Ctx,
    tree: &dyn Tree,
    roots: Vec<GoRoot>,
    docker_env: &[Setting],
) -> Vec<Finding> {
    let works: Vec<String> = roots
        .iter()
        .filter(|r| r.work)
        .map(|r| r.dir.clone())
        .collect();
    let mut roots: Vec<GoRoot> = roots
        .into_iter()
        .filter(|r| r.work || !works.iter().any(|w| covers(w, &r.dir)))
        .collect();
    for e in tree.entries() {
        if !e.path.ends_with(".go") || e.kind != EntryKind::File || e.size > SIZE_CAP {
            continue;
        }
        let dir = dir_of(&e.path);
        let Some(root) = roots
            .iter_mut()
            .filter(|r| covers(&r.dir, dir))
            .max_by_key(|r| r.dir.len())
        else {
            continue;
        };
        if let Some(text) = tree.read(&e.path).ok().and_then(|b| decode(&b)) {
            root.settings.extend(go_debug_lines(&e.path, &text));
        }
    }
    roots
        .iter()
        .map(|r| {
            let all = || r.settings.iter().chain(docker_env);
            let value_of = |k: &str, v: &str| all().rfind(|s| s.key == k && s.val == v);
            let default = all().rfind(|s| s.key == "default");
            let mut ver = default
                .and_then(|s| s.val.strip_prefix("go"))
                .and_then(|v| version(v, &[], u32::MAX))
                .or(r.ver);
            let known = |v: Option<Ver>, min: Ver| v.is_some_and(|v| v >= min);
            let off = value_of("tlsmlkem", "0").filter(|_| known(ver, [1, 24, 0]));
            let no_secp = value_of("tlssecpmlkem", "0").filter(|_| known(ver, [1, 26, 0]));
            if no_secp.is_some() {
                ver = Some([1, 25, u32::MAX]); // the 1.26 list less its two added hybrids
            }
            let groups = ver
                .and_then(|v| pick(&cx.t.go, v, None))
                .map(|r| r.groups.as_slice());
            let mut value = cx.value(groups);
            if off.is_some() && value == CapabilityValue::PqOn {
                value = CapabilityValue::PqAvailable;
            }
            let from = off.or(no_secp).or(default);
            match from {
                Some(s) => cx.finding("go", (&s.path, s.line), value, &s.text),
                None => cx.finding("go", (&r.path, r.line), value, &r.text),
            }
        })
        .collect()
}

/// 1-based line of the key `name` in `text`, as the first word of a line, a quoted string, or the
/// last part of a table header such as `[dependencies.serde]`. One pass over the text.
pub(super) fn key_lines(text: &str) -> HashMap<&str, u32> {
    let mut m = HashMap::new();
    for (i, l) in text.lines().enumerate() {
        let t = l.trim_start().trim_start_matches(['[', '"', '\'']);
        let t = t
            .find("dependencies.")
            .map_or(t, |p| &t[p + "dependencies.".len()..]);
        let end = t
            .find(|c: char| !(c.is_alphanumeric() || "_-./@".contains(c)))
            .unwrap_or(t.len());
        if end > 0 {
            m.entry(&t[..end]).or_insert(i as u32 + 1);
        }
    }
    m
}

/// `rustls` in `[dependencies]` and `[workspace.dependencies]`.
/// shortcut: a feature that another crate (tokio-rustls, reqwest) switches on for rustls is not
/// seen, nor are `[target.*.dependencies]`, Cargo.lock or a member that says `workspace = true`.
fn rustls(cx: &Ctx, path: &str, text: &str) -> Vec<Finding> {
    let Ok(doc) = text.parse::<toml::Table>() else {
        return vec![];
    };
    let tables = [
        doc.get("dependencies"),
        doc.get("workspace").and_then(|w| w.get("dependencies")),
    ];
    let Some(dep) = tables
        .into_iter()
        .flatten()
        .filter_map(|t| t.get("rustls"))
        .next()
    else {
        return vec![];
    };
    let line = key_lines(text).get("rustls").copied().unwrap_or(1);
    let source = text.lines().nth(line as usize - 1).unwrap_or("").trim();
    let (req, default, feats) = match dep {
        toml::Value::String(s) => (Some(s.as_str()), true, vec![]),
        toml::Value::Table(d) if d.contains_key("workspace") => return vec![],
        toml::Value::Table(d) => (
            d.get("version").and_then(|v| v.as_str()),
            !["default-features", "default_features"]
                .iter()
                .any(|k| d.get(*k) == Some(&toml::Value::Boolean(false))),
            d.get("features")
                .and_then(|f| f.as_array())
                .map(|a| a.iter().filter_map(|f| f.as_str()).collect())
                .unwrap_or_default(),
        ),
        _ => return vec![],
    };
    let has = |f: &str| feats.contains(&f);
    let aws = default || has("aws_lc_rs") || has("prefer-post-quantum");
    let prefer = default || has("prefer-post-quantum");
    let variant = match (aws, has("ring")) {
        _ if has("fips") => None,
        (true, true) | (false, false) => None, // both providers, or none: the code decides
        (false, true) => Some("ring"),
        (true, false) if prefer => Some("aws-lc-rs-prefer-post-quantum"),
        (true, false) => Some("aws-lc-rs"),
    };
    let row = variant
        .zip(req.and_then(|r| version(r, &['^', '='], u32::MAX)))
        .and_then(|(var, v)| pick(&cx.t.rustls, v, Some(var)));
    let value = cx.value(row.map(|r| r.groups.as_slice()));
    vec![cx.finding("rustls", (path, line), value, source)]
}

fn nvmrc(cx: &Ctx, path: &str, text: &str) -> Vec<Finding> {
    let Some((i, l)) = text.lines().enumerate().find(|(_, l)| !l.trim().is_empty()) else {
        return vec![];
    };
    let value = cx.node(version(l, &['v'], u32::MAX));
    vec![cx.finding("node", (path, i as u32 + 1), value, l.trim())]
}

fn engines_node(cx: &Ctx, path: &str, text: &str) -> Vec<Finding> {
    let Ok(doc) = serde_json::from_str::<serde_json::Value>(text) else {
        return vec![];
    };
    let Some(range) = doc["engines"]["node"].as_str() else {
        return vec![];
    };
    let from = text
        .lines()
        .position(|l| l.contains("\"engines\""))
        .unwrap_or(0);
    let line = text
        .lines()
        .enumerate()
        .skip(from)
        .find(|(_, l)| l.contains("\"node\""))
        .map_or(1, |(i, _)| i as u32 + 1);
    let value = cx.node(version(range, &[], u32::MAX));
    vec![cx.finding("node", (path, line), value, range)]
}

/// The runtime image of a Dockerfile (shortcut: the last `FROM`, resolved through the stage names
/// before it; a `RUN` line is read word by word, a line is never continued), the `ENV GODEBUG`
/// settings, and a pinned or unpinned `openssh` package.
fn dockerfile(cx: &Ctx, path: &str, text: &str) -> (Vec<Finding>, Vec<Setting>) {
    let (mut out, mut env) = (vec![], vec![]);
    let mut stages: HashMap<String, String> = HashMap::new();
    let mut last = None;
    for (i, raw) in text.lines().enumerate() {
        let (l, n) = (raw.trim(), i as u32 + 1);
        let mut words = l.split_whitespace();
        let kw = words.next().unwrap_or("").to_ascii_uppercase();
        match kw.as_str() {
            "FROM" => {
                let a: Vec<&str> = words.filter(|w| !w.starts_with("--")).collect();
                let image = a.first().map_or("", |s| s);
                let image = stages
                    .get(&image.to_lowercase())
                    .map_or(image.to_string(), Clone::clone);
                if let [_, as_, name, ..] = a.as_slice()
                    && as_.eq_ignore_ascii_case("as")
                {
                    stages.insert(name.to_lowercase(), image.clone());
                }
                last = Some((n, l, image));
            }
            "ENV" => {
                for kv in words.filter_map(|w| w.strip_prefix("GODEBUG=")) {
                    env.extend(
                        kv.trim_matches('"')
                            .split(',')
                            .filter_map(|s| setting(s, path, n, l)),
                    );
                }
            }
            "RUN" => {
                for w in words {
                    let (pkg, pin) = w.split_once('=').unwrap_or((w, ""));
                    if matches!(pkg, "openssh" | "openssh-server") {
                        let pin = pin.rsplit(':').next().unwrap_or("");
                        let row =
                            version(pin, &[], u32::MAX).and_then(|v| pick(&cx.t.openssh, v, None));
                        let value = cx.value(row.map(|r| r.groups.as_slice()));
                        out.push(cx.finding("openssh", (path, n), value, w));
                    }
                }
            }
            _ => {}
        }
    }
    if let Some((n, line, image)) = last {
        out.push(image_finding(cx, path, n, line, &image));
    }
    (out, env)
}

fn image_finding(cx: &Ctx, path: &str, n: u32, line: &str, image: &str) -> Finding {
    let image = image.split('@').next().unwrap_or("");
    let (name, tag) = match image.rsplit_once(':') {
        Some((name, tag)) if !tag.contains('/') => (name, Some(tag)),
        _ => (image, None),
    };
    let name = name.strip_prefix("docker.io/").unwrap_or(name);
    let name = name.strip_prefix("library/").unwrap_or(name);
    let tag = tag.filter(|t| !t.contains('$') && !name.contains('$'));
    if name == "node" {
        let value = cx.node(tag.and_then(|t| version(t, &[], u32::MAX)));
        return cx.finding("node", (path, n), value, line);
    }
    let row = tag.and_then(|t| {
        cx.t.images.iter().find(|i| {
            i.image == name
                && i.tags.iter().any(|x| {
                    t == x
                        || t.strip_prefix(x.as_str())
                            .is_some_and(|r| r.starts_with(['.', '-']))
                })
        })
    });
    let value = cx.value(row.and_then(|r| cx.openssl(&r.openssl)));
    cx.finding("openssl", (path, n), value, line)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::CapabilityValue::*;

    fn run(files: &[(&str, &str)], go_tls: bool, policy: &str, min: u8) -> Vec<Finding> {
        let td = tempfile::tempdir().unwrap();
        for (p, c) in files {
            let f = td.path().join(p);
            std::fs::create_dir_all(f.parent().unwrap()).unwrap();
            std::fs::write(f, c).unwrap();
        }
        let tree = crate::tree::open_dir(td.path()).unwrap();
        let ont = Ontology::embedded();
        stack_findings(&*tree, go_tls, &ont, ont.policy(policy).unwrap(), min)
    }

    fn nist(files: &[(&str, &str)]) -> Vec<Finding> {
        run(files, true, "nist", 1)
    }

    /// The one finding of a rule: its value, its source text and its path.
    fn one(f: &[Finding], rule: &str) -> (CapabilityValue, String, String) {
        let mut it = f.iter().filter(|x| x.rule == rule);
        let x = it.next().unwrap_or_else(|| panic!("no {rule} in {f:?}"));
        assert!(it.next().is_none(), "two {rule}");
        (
            x.capability.clone().unwrap(),
            x.capability_source.clone().unwrap(),
            x.path.clone(),
        )
    }

    const TLS: (&str, &str) = ("main.go", "package main\nimport \"crypto/tls\"\n");

    #[test]
    fn the_embedded_table_parses_and_names_its_sources() {
        let t = Stacks::embedded();
        assert!(
            t.go.iter()
                .chain(&t.rustls)
                .chain(&t.openssl)
                .chain(&t.node)
                .chain(&t.openssh)
                .all(|r| r.source.starts_with("http"))
        );
        assert!(t.images.iter().all(|i| i.source.starts_with("http")));
        assert_eq!(t.rustls.len(), 3);
    }

    #[test]
    fn go_version_decides() {
        let f = nist(&[("go.mod", "module m\n\ngo 1.24\n"), TLS]);
        let (v, src, path) = one(&f, "stack-go");
        assert_eq!(
            (v, src.as_str(), path.as_str()),
            (PqOn, "go 1.24", "go.mod")
        );
        let f = &f[0];
        assert_eq!(
            (f.matched.as_str(), f.kind.clone()),
            ("go", crate::model::Kind::Capability)
        );
        assert_eq!(f.line, 3);
        assert_eq!(
            one(&nist(&[("go.mod", "go 1.23\n"), TLS]), "stack-go").0,
            ClassicalOnly
        );
        assert_eq!(one(&nist(&[("go.mod", "go 1.26.1\n")]), "stack-go").0, PqOn);
        assert!(run(&[("go.mod", "go 1.24\n")], false, "nist", 1).is_empty());
        assert_eq!(
            one(&nist(&[("go.mod", "module m\n")]), "stack-go").0,
            Unknown
        );
        assert_eq!(one(&nist(&[("go.mod", "go 1.2\n")]), "stack-go").0, Unknown);
    }

    #[test]
    fn the_minimum_category_applies_to_stack_defaults() {
        let f = run(&[("go.mod", "go 1.24\n")], true, "cnsa-2.0", 5);
        assert_eq!(one(&f, "stack-go").0, ClassicalOnly);
        // Raised above the hybrid's category 3 under the nist policy too.
        assert_eq!(
            one(
                &run(&[("go.mod", "go 1.24\n")], true, "nist", 4),
                "stack-go"
            )
            .0,
            ClassicalOnly
        );
    }

    #[test]
    fn go_work_overrides_go_mod() {
        let f = nist(&[
            ("go.mod", "go 1.25\n"),
            ("go.work", "go 1.23\n"),
            ("svc/go.mod", "go 1.25\n"),
        ]);
        let (v, src, path) = one(&f, "stack-go");
        assert_eq!(
            (v, src.as_str(), path.as_str()),
            (ClassicalOnly, "go 1.23", "go.work")
        );
        // Without a workspace each module reads for itself.
        assert_eq!(
            nist(&[("a/go.mod", "go 1.25\n"), ("b/go.mod", "go 1.22\n")]).len(),
            2
        );
    }

    #[test]
    fn godebug_switches_it_off() {
        let off = |f: Vec<Finding>, want: &str, path: &str| {
            let (v, src, p) = one(&f, "stack-go");
            assert_eq!((v, src.as_str(), p.as_str()), (PqAvailable, want, path));
        };
        off(
            nist(&[("go.mod", "go 1.24\ngodebug tlsmlkem=0\n")]),
            "godebug tlsmlkem=0",
            "go.mod",
        );
        off(
            nist(&[(
                "go.mod",
                "go 1.24\ngodebug (\n\tpanicnil=1\n\ttlsmlkem=0\n)\n",
            )]),
            "tlsmlkem=0",
            "go.mod",
        );
        let f = nist(&[("go.mod", "go 1.24\ngodebug default=go1.23\n")]);
        assert_eq!(one(&f, "stack-go").0, ClassicalOnly);
        off(
            nist(&[
                ("go.mod", "go 1.25\n"),
                ("Dockerfile", "FROM scratch\nENV GODEBUG=tlsmlkem=0\n"),
            ]),
            "ENV GODEBUG=tlsmlkem=0",
            "Dockerfile",
        );
        let src = "//go:debug tlsmlkem=0\npackage main\n";
        off(
            nist(&[("go.mod", "go 1.25\n"), ("cmd/main.go", src)]),
            "//go:debug tlsmlkem=0",
            "cmd/main.go",
        );
        // Not a main package, or after the package clause: ignored.
        let late = "package main\n//go:debug tlsmlkem=0\n";
        assert_eq!(
            one(
                &nist(&[("go.mod", "go 1.25\n"), ("a.go", late)]),
                "stack-go"
            )
            .0,
            PqOn
        );
        let lib = "//go:debug tlsmlkem=0\npackage lib\n";
        assert_eq!(
            one(&nist(&[("go.mod", "go 1.25\n"), ("a.go", lib)]), "stack-go").0,
            PqOn
        );
        // tlssecpmlkem=0 keeps X25519MLKEM768 first.
        let f = nist(&[("go.mod", "go 1.26\ngodebug tlssecpmlkem=0\n")]);
        assert_eq!(one(&f, "stack-go").0, PqOn);
    }

    #[test]
    fn rustls_features() {
        let at = |dep: &str| {
            one(
                &nist(&[(
                    "Cargo.toml",
                    &format!("[package]\nname = \"a\"\n\n[dependencies]\n{dep}\n"),
                )]),
                "stack-rustls",
            )
        };
        assert_eq!(at("rustls = \"0.23\"").0, PqOn);
        assert_eq!(at("rustls = \"0.23\"").1, "rustls = \"0.23\"");
        assert_eq!(
            at("rustls = { version = \"0.23\", default-features = false, features = [\"ring\"] }")
                .0,
            ClassicalOnly
        );
        assert_eq!(at("rustls = { version = \"0.23\", default-features = false, features = [\"aws_lc_rs\"] }").0, PqAvailable);
        assert_eq!(at("rustls = { version = \"0.23\", default-features = false, features = [\"aws_lc_rs\", \"prefer-post-quantum\"] }").0, PqOn);
        assert_eq!(
            at("rustls = { version = \"0.23\", features = [\"ring\"] }").0,
            Unknown
        );
        assert_eq!(
            at("rustls = { version = \"0.23\", default-features = false }").0,
            Unknown
        );
        assert_eq!(at("rustls = \"0.23.5\"").0, Unknown); // a release before the feature was a default
        assert_eq!(at("rustls = \"0.22\"").0, Unknown);
        assert_eq!(at("rustls = \">=0.23\"").0, Unknown);
        let all = nist(&[("Cargo.toml", "[dev-dependencies]\nrustls = \"0.23\"\n")]);
        assert!(all.is_empty());
        let f = nist(&[(
            "Cargo.toml",
            "[dependencies.rustls]\nversion = \"0.23\"\nfeatures = [\"ring\"]\n",
        )]);
        assert_eq!((one(&f, "stack-rustls").0, f[0].line), (Unknown, 1));
        assert!(nist(&[("Cargo.toml", "this is [not toml")]).is_empty());
    }

    #[test]
    fn base_image() {
        let f = nist(&[("Dockerfile", "FROM alpine:3.22\nRUN true\n")]);
        let (v, src, path) = one(&f, "stack-openssl");
        assert_eq!(
            (v, src.as_str(), path.as_str()),
            (PqOn, "FROM alpine:3.22", "Dockerfile")
        );
        let at = |from: &str| one(&nist(&[("Dockerfile", from)]), "stack-openssl").0;
        assert_eq!(at("FROM alpine:3.21"), ClassicalOnly);
        assert_eq!(
            at("FROM --platform=linux/amd64 docker.io/library/debian:trixie-slim"),
            PqOn
        );
        assert_eq!(at("from ubuntu:24.04@sha256:abc"), ClassicalOnly);
        assert_eq!(at("FROM ubuntu:resolute"), PqOn);
        assert_eq!(at("FROM scratch"), Unknown);
        assert_eq!(at("FROM alpine"), Unknown);
        assert_eq!(at("FROM alpine:latest"), Unknown);
        assert_eq!(at("FROM alpine:3.2"), Unknown);
        assert_eq!(at("FROM alpine:${V}"), Unknown);
        assert_eq!(at("FROM debian:12\nFROM myorg/debian:13"), Unknown);
        // The last FROM is the runtime image; a stage name stands for its image.
        assert_eq!(
            at("FROM alpine:3.21 AS a\nFROM alpine:3.22 AS b\nFROM b AS c"),
            PqOn
        );
        assert_eq!(at("FROM alpine:3.22\nFROM alpine:3.21"), ClassicalOnly);
        let f = nist(&[("a/b.Dockerfile", "FROM scratch\n")]);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].capability_source.as_deref(), Some("FROM scratch"));
    }

    #[test]
    fn node_version_sources() {
        let at = |file: &str, text: &str| one(&nist(&[(file, text)]), "stack-node");
        assert_eq!(
            at(".nvmrc", "v22.20.0\n"),
            (PqOn, "v22.20.0".into(), ".nvmrc".into())
        );
        assert_eq!(at(".nvmrc", "22.19.0").0, ClassicalOnly);
        assert_eq!(at(".nvmrc", "22").0, PqOn); // the newest 22
        assert_eq!(at(".nvmrc", "20").0, ClassicalOnly);
        assert_eq!(at(".nvmrc", "24.4.1").0, ClassicalOnly);
        assert_eq!(at(".nvmrc", "lts/*").0, Unknown);
        assert_eq!(at(".nvmrc", "17").0, Unknown);
        assert_eq!(at(".nvmrc", "27").0, Unknown);
        let pkg = |n: &str| {
            format!(
                "{{\n  \"name\": \"a\",\n  \"node\": 1,\n  \"engines\": {{\n    \"node\": \"{n}\"\n  }}\n}}"
            )
        };
        let f = nist(&[("package.json", &pkg("24.x"))]);
        assert_eq!((one(&f, "stack-node").0, f[0].line), (PqOn, 5));
        assert_eq!(at("package.json", &pkg(">=18")).0, Unknown);
        assert_eq!(at("package.json", &pkg(">=18 <23")).0, Unknown);
        assert_eq!(at("package.json", &pkg("^22.0.0")).0, Unknown);
        assert_eq!(at("package.json", &pkg(">=18")).1, ">=18");
        assert!(nist(&[("package.json", "{\"name\": \"a\"}")]).is_empty());
        let docker = |tag: &str| at("Dockerfile", &format!("FROM node:{tag}"));
        assert_eq!(docker("22-alpine").0, PqOn);
        assert_eq!(docker("22.12.0-slim").0, ClassicalOnly);
        assert_eq!(docker("lts").0, Unknown);
        assert_eq!(docker("lts").1, "FROM node:lts");
        assert!(
            nist(&[("Dockerfile", "FROM node:22")])
                .iter()
                .all(|f| f.rule != "stack-openssl")
        );
        assert_eq!(at("Dockerfile", "FROM node").0, Unknown);
    }

    #[test]
    fn openssh_pins() {
        let at = |run: &str| {
            one(
                &nist(&[("Dockerfile", &format!("FROM scratch\nRUN {run}\n"))]),
                "stack-openssh",
            )
        };
        assert_eq!(at("apk add openssh-server=10.0_p1-r7").0, PqOn);
        assert_eq!(
            at("apt-get install -y openssh-server=1:9.9p1-3").0,
            PqAvailable
        );
        assert_eq!(
            at("apt-get install -y openssh-server=1:9.2p1-2+deb12u3").0,
            ClassicalOnly
        );
        assert_eq!(at("apt-get install -y openssh-server=1:8.9p1-3").0, Unknown);
        assert_eq!(at("apt-get install -y openssh-server").0, Unknown);
        assert_eq!(at("apt-get install openssh-server").1, "openssh-server");
    }

    #[test]
    fn scanned_text_is_bounded_and_hostile_input_is_quiet() {
        let long = format!("FROM {}:é", "é".repeat(300));
        let f = nist(&[("Dockerfile", &long)]);
        assert_eq!(
            f[0].capability_source.as_ref().unwrap().chars().count(),
            200
        );
        let junk = "\u{0}\u{feff}FROM\nFROM --platform\nENV GODEBUG=\nENV GODEBUG=,=,a\nRUN openssh=\nRUN =\n";
        let _ = nist(&[
            ("Dockerfile", junk),
            ("go.mod", "godebug (\n=\n"),
            ("x/go.work", "go\ngo \n"),
            ("p/.nvmrc", "\n\n"),
            ("q/package.json", "[]"),
        ]);
        let _ = nist(&[
            ("go.mod", "go 99999999999999.1\n"),
            (".nvmrc", "99999999999\n"),
        ]);
    }
}
