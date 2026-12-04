//! The control files under `.pqc-anything/`: policy, assets, expectations,
//! waivers, ontology and rule additions. A bad control file is always an
//! error that names the field.

use crate::model::{Dimension, PathClass, Posture};
use crate::ontology::{CATEGORIES, Ontology, Policy};
use crate::report::text::escape;
use crate::scan::chooses_in::{MAX_DEPTH, too_deep};
use crate::tree::{EntryKind, SIZE_CAP, Tree};
use globset::{Glob, GlobBuilder, GlobSet, GlobSetBuilder};
use serde::Deserialize;
use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum WitnessMode {
    #[default]
    Always,
    Touched,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Default)]
pub enum Counterparty {
    #[serde(rename = "self")]
    SelfOwned,
    #[default]
    #[serde(rename = "external")]
    External,
}

/// A missing `exposure` counts as `internet`, the more cautious reading.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum Exposure {
    #[default]
    Internet,
    Internal,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, serde::Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum WitnessKind {
    Handshake,
    Client,
    File,
    Command,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Witness {
    pub kind: WitnessKind,
    pub start: String,
    #[serde(default)]
    pub address: Option<String>,
    #[serde(default)]
    pub ca: Option<String>,
    #[serde(default)]
    pub file: Option<String>,
    #[serde(default)]
    pub dimension: Option<Dimension>,
    #[serde(default)]
    pub timeout_seconds: Option<u64>,
}

/// The time limit of a witness that sets none, in seconds.
pub const DEFAULT_WITNESS_TIMEOUT: u64 = 120;
const MAX_WITNESS_TIMEOUT: u64 = 3600;

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Endpoint {
    pub address: String,
    #[serde(default)]
    pub server_name: Option<String>,
    #[serde(default)]
    pub ca: Option<String>,
    #[serde(default)]
    pub expect: BTreeMap<Dimension, Posture>,
    #[serde(default)]
    pub from: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Asset {
    pub name: String,
    #[serde(default)]
    pub paths: Vec<String>,
    #[serde(default)]
    pub counterparty: Counterparty,
    #[serde(default)]
    pub persisted: bool,
    #[serde(default)]
    pub exposure: Exposure,
    #[serde(default)]
    pub secret_for_years: Option<u32>,
    #[serde(default)]
    pub migration_years: Option<u32>,
    #[serde(default)]
    pub witness: Option<Witness>,
    #[serde(default)]
    pub expect: BTreeMap<Dimension, Posture>,
    #[serde(default)]
    pub endpoints: Vec<Endpoint>,
    #[serde(default)]
    pub min_category: Option<u8>,
    #[serde(default)]
    pub chooses_in: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Target {
    pub dimension: Dimension,
    pub date: String,
    #[serde(default)]
    pub posture: Option<Posture>,
    #[serde(default)]
    pub asset: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Waiver {
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub algorithm: String,
    #[serde(default)]
    pub reason: String,
    #[serde(default)]
    pub owner: String,
    #[serde(default)]
    pub expires: String,
}

#[derive(Debug, Clone)]
pub struct Control {
    pub policy: Policy,
    pub min_category: u8,
    pub approvers: Vec<String>,
    pub witnesses: WitnessMode,
    pub protected: Vec<String>,
    pub assets: Vec<Asset>,
    pub targets: Vec<Target>,
    pub waivers: Vec<Waiver>,
    pub ontology: Ontology,
    /// (path, text) of each `rules/*.yaml`, for the rule loader.
    pub user_rules_yaml: Vec<(String, String)>,
    /// True when a `config.yaml` was read.
    pub present: bool,
    pub path_globs: PathGlobs,
}

/// Globs of the `test`, `vendor` and `doc` path classes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathGlobs {
    pub test: Vec<String>,
    pub vendor: Vec<String>,
    pub doc: Vec<String>,
}

impl Default for PathGlobs {
    fn default() -> Self {
        let own = |d: &[&str]| d.iter().map(|s| s.to_string()).collect();
        PathGlobs {
            test: own(DEFAULT_TEST),
            vendor: own(DEFAULT_VENDOR),
            doc: own(DEFAULT_DOC),
        }
    }
}

/// Globs were validated at load; an invalid one in a hand-built value matches nothing.
pub(crate) fn matches_any(patterns: &[String], path: &str) -> bool {
    patterns
        .iter()
        .any(|p| glob(p).is_ok_and(|g| g.compile_matcher().is_match(path)))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigError {
    pub file: String,
    pub field: String,
    pub line: Option<usize>,
    pub message: String,
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", escape(&self.file), escape(&self.field))?;
        if let Some(l) = self.line {
            write!(f, " (line {l})")?;
        }
        write!(f, ": {}", self.message)
    }
}

impl std::error::Error for ConfigError {}

fn err(file: &str, field: impl Into<String>, message: impl Into<String>) -> ConfigError {
    ConfigError {
        file: file.to_string(),
        field: field.into(),
        line: None,
        message: message.into(),
    }
}

const DEFAULT_TEST: &[&str] = &[
    "**/test/**",
    "**/tests/**",
    "**/testdata/**",
    "**/*_test.*",
    "**/*.test.*",
    "**/*.spec.*",
];
const DEFAULT_VENDOR: &[&str] = &["vendor/**", "node_modules/**", "third_party/**"];
const DEFAULT_DOC: &[&str] = &["**/*.md", "**/*.rst", "**/*.adoc"];

/// The policy used when `config.yaml` names none.
const DEFAULT_POLICY: &str = "nist";
const DATE_MSG: &str = "not a calendar date; write it as YYYY-MM-DD";

fn category_msg() -> String {
    format!(
        "is outside {} to {}; set a number in that range",
        CATEGORIES.start(),
        CATEGORIES.end()
    )
}

/// `*` stays inside one path segment; `**` crosses directories.
fn glob(pattern: &str) -> Result<Glob, globset::Error> {
    GlobBuilder::new(pattern).literal_separator(true).build()
}

fn glob_set(file: &str, field: &str, patterns: &[String]) -> Result<GlobSet, ConfigError> {
    let mut b = GlobSetBuilder::new();
    for (i, p) in patterns.iter().enumerate() {
        let g = glob(p).map_err(|e| err(file, format!("{field}[{i}]"), bad_glob(&e)))?;
        b.add(g);
    }
    b.build().map_err(|e| err(file, field, e.to_string()))
}

/// A real calendar date written `YYYY-MM-DD`.
pub fn is_date(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return false;
    }
    let num = |r: std::ops::Range<usize>| {
        s.get(r)
            .filter(|t| t.bytes().all(|c| c.is_ascii_digit()))
            .and_then(|t| t.parse::<u32>().ok())
    };
    let (Some(y), Some(m), Some(d)) = (num(0..4), num(5..7), num(8..10)) else {
        return false;
    };
    let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    let days = match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return false,
    };
    (1..=days).contains(&d)
}

fn dim_name(d: &Dimension) -> &'static str {
    match d {
        Dimension::KeyExchange => "key_exchange",
        Dimension::Signature => "signature",
        Dimension::StoredData => "stored_data",
    }
}

pub fn witness_max(kind: &WitnessKind) -> Posture {
    match kind {
        WitnessKind::Handshake | WitnessKind::Client => Posture::PqRequired,
        WitnessKind::File | WitnessKind::Command => Posture::PqPreferred,
    }
}

/// The dimensions a witness can observe: `file` reads a signature, `command` only its own `dimension`.
pub fn witness_covers(w: &Witness, dim: Dimension) -> bool {
    match w.kind {
        WitnessKind::Handshake | WitnessKind::Client => {
            matches!(dim, Dimension::KeyExchange | Dimension::Signature)
        }
        WitnessKind::File => dim == Dimension::Signature,
        WitnessKind::Command => w.dimension.as_ref() == Some(&dim),
    }
}

/// `127.0.0.1:<port>`, `[::1]:<port>` or `localhost:<port>`; nothing else.
pub fn is_loopback(address: &str) -> bool {
    let Some((host, port)) = address.rsplit_once(':') else {
        return false;
    };
    port.parse::<u16>().is_ok()
        && (host == "127.0.0.1" || host == "[::1]" || host.eq_ignore_ascii_case("localhost"))
}

/// A GitHub login: `^[A-Za-z0-9][A-Za-z0-9-]{0,38}$`.
fn is_approver_name(s: &str) -> bool {
    let b = s.as_bytes();
    (1..=39).contains(&b.len())
        && b[0].is_ascii_alphanumeric()
        && b.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'-')
}

/// Checks that `w` has the fields its kind needs and none it does not use.
fn check_witness_fields(
    file: &str,
    f: &dyn Fn(&str) -> String,
    w: &Witness,
) -> Result<(), ConfigError> {
    use WitnessKind::*;
    let (kind, needs, allows): (&str, &[&str], &[&str]) = match w.kind {
        Handshake => ("handshake", &["address", "ca"], &["address", "ca"]),
        Client => ("client", &[], &[]),
        File => ("file", &["file"], &["file", "ca"]),
        Command => ("command", &["dimension"], &["dimension"]),
    };
    let given = [
        ("address", w.address.is_some()),
        ("ca", w.ca.is_some()),
        ("file", w.file.is_some()),
        ("dimension", w.dimension.is_some()),
    ];
    for (name, present) in given {
        if present && !allows.contains(&name) {
            return Err(err(
                file,
                f(&format!("witness.{name}")),
                format!("a {kind} witness does not use `{name}`; remove it"),
            ));
        }
        if !present && needs.contains(&name) {
            return Err(err(
                file,
                f(&format!("witness.{name}")),
                format!("a {kind} witness needs `{name}`; add it"),
            ));
        }
    }
    if let Some(a) = w.address.as_deref().filter(|a| !is_loopback(a)) {
        return Err(err(
            file,
            f("witness.address"),
            format!(
                "{a:?} is not a loopback address; use 127.0.0.1:<port>, [::1]:<port> or localhost:<port>"
            ),
        ));
    }
    if w.timeout_seconds
        .is_some_and(|t| !(1..=MAX_WITNESS_TIMEOUT).contains(&t))
    {
        return Err(err(
            file,
            f("witness.timeout_seconds"),
            format!("is outside 1 to {MAX_WITNESS_TIMEOUT} seconds; set a number in that range"),
        ));
    }
    Ok(())
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct RawPaths {
    test: Option<Vec<String>>,
    vendor: Option<Vec<String>>,
    doc: Option<Vec<String>>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct RawConfig {
    policy: Option<String>,
    min_category: Option<u8>,
    #[serde(default)]
    approvers: Vec<String>,
    witnesses: Option<WitnessMode>,
    #[serde(default)]
    protected: Vec<String>,
    paths: Option<RawPaths>,
    #[serde(default)]
    assets: Vec<Asset>,
    #[serde(default)]
    targets: Vec<Target>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawWaivers {
    #[serde(default)]
    waivers: Vec<Waiver>,
}

/// Where control files come from: the tree, or a directory on disk.
enum Src<'a> {
    Tree(&'a dyn Tree),
    Dir { base: PathBuf, config: PathBuf },
}

const TOO_LARGE: &str = "larger than the 1 MiB size cap, so not read; make the file smaller";
const NOT_A_LINK: &str =
    "a control file must be a regular file, not a link; replace the link with the file";

fn bad_glob(e: &globset::Error) -> String {
    format!("{}; correct the pattern", escape(&e.to_string()))
}

impl Src<'_> {
    /// `Ok(None)` when the file does not exist. Returns (name for messages, text). A file over the
    /// size cap or with deep brackets is refused before the YAML parser, which is slow on both.
    fn read(&self, name: &str) -> Result<Option<(String, String)>, ConfigError> {
        let got = self.read_any(name)?;
        if let Some((file, text)) = &got {
            if text.len() as u64 > SIZE_CAP {
                return Err(err(file, "(file)", TOO_LARGE));
            }
            if too_deep(text) {
                let why = format!(
                    "brackets nested deeper than {MAX_DEPTH}, so not parsed; nest them less"
                );
                return Err(err(file, "(file)", why));
            }
        }
        Ok(got)
    }

    fn read_any(&self, name: &str) -> Result<Option<(String, String)>, ConfigError> {
        match self {
            Src::Tree(t) => {
                let path = format!(".pqc-anything/{name}");
                match t.entries().iter().find(|e| e.path == path) {
                    None => return Ok(None),
                    // A link would let a change to its target edit the control unseen.
                    Some(e) if matches!(e.kind, EntryKind::LinkInside | EntryKind::LinkOutside) => {
                        return Err(err(&path, "(file)", NOT_A_LINK));
                    }
                    // The size the tree recorded: a huge file is refused before it is read.
                    Some(e) if e.size > SIZE_CAP => return Err(err(&path, "(file)", TOO_LARGE)),
                    Some(_) => {}
                }
                let bytes = t
                    .read(&path)
                    .map_err(|e| err(&path, "(file)", crate::tree::read_error(&e)))?;
                let text = String::from_utf8(bytes).map_err(|_| {
                    err(
                        &path,
                        "(file)",
                        "the file is not valid UTF-8; save it as UTF-8 text",
                    )
                })?;
                Ok(Some((path, text)))
            }
            Src::Dir { base, config } => {
                let path = if name == "config.yaml" {
                    config.clone()
                } else {
                    base.join(name)
                };
                let shown = path.display().to_string();
                let file = match std::fs::File::open(&path) {
                    Ok(f) => f,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                    Err(e) => return Err(err(&shown, "(file)", crate::tree::read_error(&e))),
                };
                if file.metadata().is_ok_and(|m| m.len() > SIZE_CAP) {
                    return Err(err(&shown, "(file)", TOO_LARGE));
                }
                // Bounded even where the length is not known first (a pipe, a growing file).
                let mut text = String::new();
                std::io::Read::read_to_string(
                    &mut std::io::Read::take(file, SIZE_CAP + 1),
                    &mut text,
                )
                .map_err(|e| err(&shown, "(file)", crate::tree::read_error(&e)))?;
                Ok(Some((shown, text)))
            }
        }
    }

    fn rules(&self) -> Result<Vec<(String, String)>, ConfigError> {
        let mut names: Vec<String> = match self {
            Src::Tree(t) => t
                .entries()
                .iter()
                .filter_map(|e| e.path.strip_prefix(".pqc-anything/rules/"))
                .filter(|n| !n.contains('/') && n.ends_with(".yaml"))
                .map(str::to_string)
                .collect(),
            Src::Dir { base, .. } => {
                let dir = base.join("rules");
                let shown = dir.display().to_string();
                match std::fs::read_dir(&dir) {
                    Ok(rd) => {
                        let mut v = Vec::new();
                        for e in rd {
                            let name = e
                                .map_err(|e| err(&shown, "(file)", crate::tree::read_error(&e)))?
                                .file_name()
                                .into_string()
                                .map_err(|n| {
                                    err(
                                        &shown,
                                        "(file)",
                                        format!("file name {n:?} is not UTF-8; rename the file"),
                                    )
                                })?;
                            if name.ends_with(".yaml") {
                                v.push(name);
                            }
                        }
                        v
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
                    Err(e) => return Err(err(&shown, "(file)", crate::tree::read_error(&e))),
                }
            }
        };
        names.sort();
        names
            .iter()
            .map(|n| {
                let name = format!("rules/{n}");
                self.read(&name)?.ok_or_else(|| {
                    err(
                        &name,
                        "(file)",
                        "the file disappeared while it was read; run the command again",
                    )
                })
            })
            .collect()
    }
}

fn parse<T: serde::de::DeserializeOwned>(file: &str, text: &str) -> Result<T, ConfigError> {
    serde_yaml_ng::from_str(text).map_err(|e| {
        let msg = e.to_string();
        let line = e.location().map(|l| l.line());
        let shown = escape(&msg);
        let message = if msg.contains("unknown field `") {
            format!("{shown}; remove the key or correct its name")
        } else if msg.contains("missing field `") {
            format!("{shown}; add the key")
        } else {
            format!("{shown}; correct the YAML at that place")
        };
        ConfigError {
            file: file.to_string(),
            field: field_of(&msg, text, line),
            line,
            message,
        }
    })
}

/// serde names the field only for unknown and missing keys. For other
/// type errors, name the key on the line the error points at.
fn field_of(msg: &str, text: &str, line: Option<usize>) -> String {
    for lead in ["unknown field `", "missing field `"] {
        if let Some(i) = msg.find(lead) {
            let rest = &msg[i + lead.len()..];
            if let Some(j) = rest.find('`') {
                return rest[..j].to_string();
            }
        }
    }
    let typed = [
        "invalid type",
        "unknown variant",
        "invalid value",
        "invalid length",
        "duplicate",
    ];
    if typed.iter().any(|k| msg.contains(k))
        && let Some(src) = line.and_then(|l| text.lines().nth(l.checked_sub(1)?))
        && let Some((key, _)) = src.trim_start().trim_start_matches("- ").split_once(':')
    {
        return key.trim().trim_matches('"').to_string();
    }
    "(yaml syntax)".to_string()
}

fn parse_waivers(file: &str, text: &str) -> Result<Vec<Waiver>, ConfigError> {
    // Accepts a bare list or a `waivers:` key.
    let waivers = match parse::<serde_yaml_ng::Value>(file, text)? {
        serde_yaml_ng::Value::Null => Vec::new(),
        serde_yaml_ng::Value::Sequence(_) => parse(file, text)?,
        _ => parse::<RawWaivers>(file, text)?.waivers,
    };
    for (i, w) in waivers.iter().enumerate() {
        for (name, v) in [
            ("path", &w.path),
            ("algorithm", &w.algorithm),
            ("reason", &w.reason),
            ("owner", &w.owner),
            ("expires", &w.expires),
        ] {
            if v.trim().is_empty() {
                return Err(err(
                    file,
                    format!("waivers[{i}].{name}"),
                    "is missing or empty; fill it in",
                ));
            }
        }
        glob(&w.path).map_err(|e| err(file, format!("waivers[{i}].path"), bad_glob(&e)))?;
        if !is_date(&w.expires) {
            return Err(err(file, format!("waivers[{i}].expires"), DATE_MSG));
        }
    }
    Ok(waivers)
}

/// Host (ASCII case-insensitive) and port (as a number): two spellings of one endpoint match.
pub fn address_key(address: &str) -> String {
    match address.rsplit_once(':') {
        Some((h, p)) => match p.parse::<u16>() {
            Ok(p) => format!("{}:{p}", h.to_ascii_lowercase()),
            Err(_) => address.to_ascii_lowercase(),
        },
        None => address.to_ascii_lowercase(),
    }
}

/// A file `load_control` reads from a tree. Other files under `.pqc-anything/` are scanned.
pub fn is_loaded_control(path: &str) -> bool {
    match path.strip_prefix(".pqc-anything/") {
        Some("config.yaml" | "waivers.yaml" | "ontology.yaml") => true,
        Some(p) => p
            .strip_prefix("rules/")
            .is_some_and(|n| !n.contains('/') && n.ends_with(".yaml")),
        None => false,
    }
}

pub fn load_control(
    tree: &dyn Tree,
    config_override: Option<&Path>,
) -> Result<Control, ConfigError> {
    let src = match config_override {
        Some(p) => Src::Dir {
            base: p
                .parent()
                .filter(|b| !b.as_os_str().is_empty())
                .unwrap_or(Path::new("."))
                .to_path_buf(),
            config: p.to_path_buf(),
        },
        None => Src::Tree(tree),
    };
    // The control directories hold no entry of their own unless they are a link (or a file).
    if let Src::Tree(t) = &src
        && let Some(e) = t
            .entries()
            .iter()
            .find(|e| e.path == ".pqc-anything" || e.path == ".pqc-anything/rules")
    {
        return Err(err(
            &e.path,
            "(file)",
            "a control directory must be a directory, not a link; replace the link with the directory",
        ));
    }

    let mut ontology = Ontology::embedded();
    if let Some((file, text)) = src.read("ontology.yaml")? {
        ontology = ontology
            .with_additions(&text)
            .map_err(|e| err(&file, "ontology", format!("{e:#}")))?;
    }

    let config = src.read("config.yaml")?;
    if let (None, Some(p)) = (&config, config_override) {
        return Err(err(
            &p.display().to_string(),
            "(file)",
            "the configuration file does not exist; check the --config path",
        ));
    }
    let waivers = || -> Result<Vec<Waiver>, ConfigError> {
        match src.read("waivers.yaml")? {
            Some((f, text)) => parse_waivers(&f, &text),
            None => Ok(Vec::new()),
        }
    };
    let Some((file, text)) = config else {
        return Ok(Control {
            waivers: waivers()?,
            ontology,
            user_rules_yaml: src.rules()?,
            ..Control::defaults()
        });
    };
    let raw = parse::<Option<RawConfig>>(&file, &text)?.unwrap_or_default();

    let policy_name = raw.policy.as_deref().unwrap_or(DEFAULT_POLICY);
    let policy = ontology
        .policy(policy_name)
        .ok_or_else(|| {
            err(
                &file,
                "policy",
                format!(
                    "unknown policy {policy_name:?}; name a policy the ontology lists, such as nist"
                ),
            )
        })?
        .clone();
    let min_category = match raw.min_category {
        None => policy.min_category,
        Some(m) if !CATEGORIES.contains(&m) => {
            return Err(err(&file, "min_category", category_msg()));
        }
        Some(m) if m < policy.min_category => {
            return Err(err(
                &file,
                "min_category",
                format!(
                    "cannot be below {}, the minimum of policy {}; raise it, or choose another policy",
                    policy.min_category,
                    escape(&policy.name)
                ),
            ));
        }
        Some(m) => m,
    };

    let paths = raw.paths.unwrap_or_default();
    let d = PathGlobs::default();
    let path_globs = PathGlobs {
        test: paths.test.unwrap_or(d.test),
        vendor: paths.vendor.unwrap_or(d.vendor),
        doc: paths.doc.unwrap_or(d.doc),
    };
    glob_set(&file, "paths.test", &path_globs.test)?;
    glob_set(&file, "paths.vendor", &path_globs.vendor)?;
    glob_set(&file, "paths.doc", &path_globs.doc)?;
    let protected_set = glob_set(&file, "protected", &raw.protected)?;
    if let Some(i) = raw.approvers.iter().position(|a| !is_approver_name(a)) {
        return Err(err(
            &file,
            format!("approvers[{i}]"),
            "is not a GitHub login; write letters, digits and hyphens, 1 to 39 characters, not starting with a hyphen",
        ));
    }

    let mut names = HashSet::new();
    let mut address_owner: std::collections::HashMap<String, &str> = Default::default();
    for (i, a) in raw.assets.iter().enumerate() {
        let f = |s: &str| format!("assets[{i}].{s}");
        if a.name.trim().is_empty() {
            return Err(err(&file, f("name"), "is empty; give the asset a name"));
        }
        if !names.insert(a.name.as_str()) {
            return Err(err(
                &file,
                f("name"),
                format!(
                    "asset name {:?} is used twice; give each asset its own name",
                    a.name
                ),
            ));
        }
        if a.min_category.is_some_and(|m| !CATEGORIES.contains(&m)) {
            return Err(err(&file, f("min_category"), category_msg()));
        }
        glob_set(&file, &f("paths"), &a.paths)?;
        glob_set(&file, &f("chooses_in"), &a.chooses_in)?;

        if let Some(w) = &a.witness {
            check_witness_fields(&file, &f, w)?;
            if !protected_set.is_match(&w.start) {
                return Err(err(
                    &file,
                    f("witness.start"),
                    "is not under a path listed in `protected`; add its path to `protected`",
                ));
            }
            for (d, p) in a.expect.iter().filter(|(_, p)| **p > Posture::Classical) {
                let field = f(&format!("expect.{}", dim_name(d)));
                if !witness_covers(w, d.clone()) {
                    return Err(err(
                        &file,
                        field,
                        "the witness does not cover this dimension; use a witness that reads it, or remove the expectation",
                    ));
                }
                if *p > witness_max(&w.kind) {
                    return Err(err(
                        &file,
                        field,
                        "the witness cannot read a posture this high; lower the expectation, or use a witness that reads it",
                    ));
                }
            }
        }

        if a.expect.values().any(|p| *p > Posture::Classical) && a.witness.is_none() {
            return Err(err(
                &file,
                f("expect"),
                "an expectation above classical needs a witness; add a witness to the asset",
            ));
        }
        for (j, e) in a.endpoints.iter().enumerate() {
            let ef = |s: &str| f(&format!("endpoints[{j}].{s}"));
            if e.address.trim().is_empty() {
                return Err(err(&file, ef("address"), "is empty; give host:port"));
            }
            // Two assets may not claim one endpoint: the stricter one could be dropped unseen.
            if let Some(other) = address_owner.insert(address_key(&e.address), a.name.as_str())
                && other != a.name
            {
                return Err(err(
                    &file,
                    ef("address"),
                    format!(
                        "endpoint {} is listed under assets {} and {}; list it under one asset only",
                        escape(&e.address),
                        escape(other),
                        escape(&a.name)
                    ),
                ));
            }
            if e.from.as_deref().is_some_and(|d| !is_date(d)) {
                return Err(err(&file, ef("from"), DATE_MSG));
            }
            if e.expect.contains_key(&Dimension::StoredData) {
                return Err(err(
                    &file,
                    ef("expect.stored_data"),
                    "an endpoint speaks only for key_exchange and signature; remove stored_data",
                ));
            }
        }

        if a.witness.is_some() {
            for e in a.endpoints.iter().filter(|e| e.from.is_none()) {
                for (d, p) in &e.expect {
                    if a.expect.get(d).unwrap_or(&Posture::Classical) < p {
                        return Err(err(
                            &file,
                            f(&format!("expect.{}", dim_name(d))),
                            format!(
                                "is below the expectation of endpoint {} that has no `from` date; raise it, or give the endpoint a `from` date",
                                escape(&e.address)
                            ),
                        ));
                    }
                }
            }
        }
    }

    for (i, t) in raw.targets.iter().enumerate() {
        if !is_date(&t.date) {
            return Err(err(&file, format!("targets[{i}].date"), DATE_MSG));
        }
        if t.asset.as_deref().is_some_and(|n| !names.contains(n)) {
            return Err(err(
                &file,
                format!("targets[{i}].asset"),
                "names no asset; name one of `assets`",
            ));
        }
    }

    let waivers = waivers()?;

    Ok(Control {
        policy,
        min_category,
        approvers: raw.approvers,
        witnesses: raw.witnesses.unwrap_or_default(),
        protected: raw.protected,
        assets: raw.assets,
        targets: raw.targets,
        waivers,
        ontology,
        user_rules_yaml: src.rules()?,
        present: true,
        path_globs,
    })
}

impl Control {
    /// The state with no control files.
    #[expect(
        clippy::expect_used,
        reason = "the embedded ontology always holds the default policy; a unit test builds it"
    )]
    pub fn defaults() -> Control {
        let ontology = Ontology::embedded();
        let policy = ontology
            .policy(DEFAULT_POLICY)
            .expect("the embedded ontology has the default policy")
            .clone();
        Control {
            min_category: policy.min_category,
            policy,
            approvers: Vec::new(),
            witnesses: WitnessMode::Always,
            protected: Vec::new(),
            assets: Vec::new(),
            targets: Vec::new(),
            waivers: Vec::new(),
            ontology,
            user_rules_yaml: Vec::new(),
            present: false,
            path_globs: PathGlobs::default(),
        }
    }

    /// By globs only; the doc rule for non-text files is applied by the caller.
    pub fn path_class(&self, path: &str) -> PathClass {
        let g = &self.path_globs;
        if matches_any(&g.test, path) {
            PathClass::Test
        } else if matches_any(&g.vendor, path) {
            PathClass::Vendor
        } else if matches_any(&g.doc, path) {
            PathClass::Doc
        } else {
            PathClass::Product
        }
    }

    /// True when `path` matches a `protected` glob.
    pub fn is_protected(&self, path: &str) -> bool {
        matches_any(&self.protected, path)
    }

    /// The first asset, in file order, whose paths contain `path`.
    pub fn asset_of(&self, path: &str) -> Option<&Asset> {
        self.assets.iter().find(|a| matches_any(&a.paths, path))
    }

    pub fn waiver_for(&self, path: &str, algorithm: &str, as_of: &str) -> Option<&Waiver> {
        self.waivers.iter().find(|w| {
            w.algorithm.eq_ignore_ascii_case(algorithm)
                && w.expires.as_str() >= as_of
                && matches_any(std::slice::from_ref(&w.path), path)
        })
    }

    pub fn min_category_for(&self, asset: Option<&Asset>) -> u8 {
        asset
            .and_then(|a| a.min_category)
            .map_or(self.min_category, |m| m.max(self.min_category))
    }
}

impl Asset {
    pub fn new(name: &str) -> Asset {
        Asset {
            name: name.to_string(),
            paths: Vec::new(),
            counterparty: Counterparty::External,
            persisted: false,
            exposure: Exposure::Internet,
            secret_for_years: None,
            migration_years: None,
            witness: None,
            expect: BTreeMap::new(),
            endpoints: Vec::new(),
            min_category: None,
            chooses_in: Vec::new(),
        }
    }

    /// The entry for `address` with the latest `from` that is not after
    /// `as_of` (no `from` counts as the start) speaks; no entry means classical.
    pub fn endpoint_expectation(&self, address: &str, dim: Dimension, as_of: &str) -> Posture {
        self.endpoints
            .iter()
            .filter(|e| e.address == address && e.from.as_deref().is_none_or(|f| f <= as_of))
            .max_by(|a, b| a.from.cmp(&b.from))
            .and_then(|e| e.expect.get(&dim))
            .cloned()
            .unwrap_or(Posture::Classical)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tree::Entry;
    use std::collections::HashMap;

    #[test]
    fn loaded_control_files_are_only_those_the_loader_reads() {
        for p in [
            ".pqc-anything/config.yaml",
            ".pqc-anything/waivers.yaml",
            ".pqc-anything/ontology.yaml",
            ".pqc-anything/rules/x.yaml",
        ] {
            assert!(is_loaded_control(p), "{p}");
        }
        for p in [
            ".pqc-anything/tools/sign.go",
            ".pqc-anything/witness.sh",
            ".pqc-anything/rules/deeper/y.yaml",
            ".pqc-anything/rules/x.yml",
            ".pqc-anything/other.yaml",
            "src/.pqc-anything/config.yaml",
        ] {
            assert!(!is_loaded_control(p), "{p}");
        }
    }

    const SKETCH: &str = include_str!("../tests/fixtures/config/sketch.yaml");

    struct MemTree {
        entries: Vec<Entry>,
        files: HashMap<String, Vec<u8>>,
    }

    impl MemTree {
        fn new(files: &[(&str, &str)]) -> MemTree {
            MemTree {
                entries: files
                    .iter()
                    .map(|(p, t)| Entry {
                        path: p.to_string(),
                        kind: EntryKind::File,
                        size: t.len() as u64,
                    })
                    .collect(),
                files: files
                    .iter()
                    .map(|(p, t)| (p.to_string(), t.as_bytes().to_vec()))
                    .collect(),
            }
        }
    }

    impl Tree for MemTree {
        fn entries(&self) -> &[Entry] {
            &self.entries
        }
        fn read(&self, path: &str) -> std::io::Result<Vec<u8>> {
            self.files
                .get(path)
                .cloned()
                .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::NotFound))
        }
        fn is_git(&self) -> bool {
            false
        }
    }

    fn load(config: &str) -> Result<Control, ConfigError> {
        load_control(
            &MemTree::new(&[(".pqc-anything/config.yaml", config)]),
            None,
        )
    }

    fn edit(from: &str, to: &str) -> String {
        assert!(SKETCH.contains(from), "sketch lacks {from:?}");
        SKETCH.replacen(from, to, 1)
    }

    const WITNESS_BLOCK: &str = "    witness:\n      kind: handshake\n      start: \"scripts/pqc/run-test-server.sh\"\n      address: \"127.0.0.1:8443\"\n      ca: \"testdata/ca.pem\"\n";
    const ASSET_EXPECT: &str = "expect: { key_exchange: pq-preferred }       # asset expectation";

    #[test]
    fn a_huge_control_file_is_refused_before_it_is_read() {
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir(d.path().join(".pqc-anything")).unwrap();
        let path = d.path().join(".pqc-anything/config.yaml");
        // sparse: 1 GiB long, no data on disk
        std::fs::File::create(&path)
            .unwrap()
            .set_len(1 << 30)
            .unwrap();
        let tree = crate::tree::open_dir(d.path()).unwrap();
        for over in [None, Some(path.as_path())] {
            let start = std::time::Instant::now();
            let e = load_control(tree.as_ref(), over).unwrap_err();
            assert!(start.elapsed().as_millis() < 100, "{over:?}");
            assert!(e.file.ends_with("config.yaml"), "{}", e.file);
        }
    }

    #[test]
    fn a_deep_or_large_control_file_is_refused_at_once() {
        let deep = format!("a: {}", "[".repeat(200_000));
        let large = "#".repeat(crate::tree::SIZE_CAP as usize + 1);
        for name in [
            "config.yaml",
            "waivers.yaml",
            "ontology.yaml",
            "rules/r.yaml",
        ] {
            let path = format!(".pqc-anything/{name}");
            for text in [&deep, &large] {
                let start = std::time::Instant::now();
                let e = load_control(&MemTree::new(&[(&path, text)]), None).unwrap_err();
                assert!(start.elapsed().as_millis() < 500, "{path}");
                assert_eq!(e.file, path);
            }
        }
    }

    #[test]
    fn one_endpoint_under_two_assets_is_refused() {
        let yaml = SKETCH.replace(
            "    min_category: 5          # may raise",
            "    endpoints:\n      - address: \"API.example.com:0443\"\n    min_category: 5          # may raise",
        );
        let e = load(&yaml).err().unwrap();
        assert_eq!(e.field, "assets[1].endpoints[0].address");
        assert!(
            e.message
                .contains("is listed under assets api-tls and customer-records"),
            "{e}"
        );
        // the same address twice under one asset (dated entries) still loads
        assert!(load(SKETCH).is_ok());
    }

    #[test]
    fn no_control_files_gives_defaults() {
        let c = load_control(&MemTree::new(&[("src/main.rs", "")]), None).unwrap();
        assert!(!c.present);
        assert_eq!(c.policy.name, "nist");
        assert_eq!(c.min_category, 1);
        assert_eq!(c.witnesses, WitnessMode::Always);
        assert!(c.assets.is_empty() && c.waivers.is_empty());
        for (p, class) in [
            ("pkg/a_test.go", PathClass::Test),
            ("tests/x.py", PathClass::Test),
            ("web/a.spec.ts", PathClass::Test),
            ("vendor/x.go", PathClass::Vendor),
            ("node_modules/a/b.js", PathClass::Vendor),
            ("third_party/z.c", PathClass::Vendor),
            ("docs/readme.md", PathClass::Doc),
            ("a.rst", PathClass::Doc),
            ("a.adoc", PathClass::Doc),
            ("notes.txt", PathClass::Product),
            ("src/main.rs", PathClass::Product),
        ] {
            assert_eq!(c.path_class(p), class, "{p}");
        }
    }

    #[test]
    fn the_spec_sketch_parses() {
        let c = load(SKETCH).unwrap();
        assert!(c.present);
        assert_eq!(c.assets.len(), 2);
        assert_eq!(c.asset_of("src/server/main.go").unwrap().name, "api-tls");
        let rec = c.asset_of("config/crypto.yaml").unwrap();
        assert_eq!(rec.name, "customer-records");
        assert!(c.asset_of("README.md").is_none());
        assert!(rec.persisted);
        assert_eq!(rec.min_category, Some(5));
        assert_eq!(rec.chooses_in, ["config/crypto.yaml"]);
        assert_eq!(c.min_category_for(Some(rec)), 5);
        assert_eq!(c.min_category_for(None), 3);
        assert_eq!(c.approvers, ["alice", "bob"]);
        assert_eq!(c.targets.len(), 1);
        assert_eq!(c.targets[0].posture, Some(Posture::PqPreferred));
        // The sketch's own path classes replace the defaults for those classes.
        assert_eq!(c.path_class("x/a_test.go"), PathClass::Test);
        assert_eq!(c.path_class("x/a.test.js"), PathClass::Product);
    }

    #[test]
    fn first_asset_in_file_order_wins() {
        let c = load(
            "assets:\n  - name: one\n    paths: [\"src/**\"]\n  - name: two\n    paths: [\"**/*.go\"]\n",
        )
        .unwrap();
        assert_eq!(c.asset_of("src/x.go").unwrap().name, "one");
        assert_eq!(c.asset_of("lib/x.go").unwrap().name, "two");
    }

    #[test]
    fn endpoint_expectation_in_force() {
        let c = load(SKETCH).unwrap();
        let a = c.asset_of("src/server/main.go").unwrap();
        let kx = || Dimension::KeyExchange;
        let addr = "api.example.com:443";
        assert_eq!(
            a.endpoint_expectation(addr, kx(), "2026-12-03"),
            Posture::PqPreferred
        );
        assert_eq!(
            a.endpoint_expectation(addr, kx(), "2030-01-01"),
            Posture::PqRequired
        );
        assert_eq!(
            a.endpoint_expectation(addr, kx(), "2031-06-01"),
            Posture::PqRequired
        );
        assert_eq!(
            a.endpoint_expectation("nowhere:1", kx(), "2031-06-01"),
            Posture::Classical
        );
        let c = load(
            "assets:\n  - name: a\n    endpoints:\n      - address: \"h:1\"\n        expect: { key_exchange: pq-required }\n        from: 2099-01-01\n",
        )
        .unwrap();
        assert_eq!(
            c.assets[0].endpoint_expectation("h:1", kx(), "2026-12-03"),
            Posture::Classical
        );
    }

    #[test]
    fn every_configuration_error_names_its_field() {
        let cases: Vec<(String, &str)> = vec![
            (edit("policy: nist", "policy: iso"), "policy"),
            (edit("min_category: 3", "min_category: 0"), "min_category"),
            (edit("min_category: 3", "min_category: 6"), "min_category"),
            (edit("policy: nist", "policy: cnsa-2.0"), "min_category"),
            (edit(WITNESS_BLOCK, ""), "assets[0].expect"),
            (
                edit(ASSET_EXPECT, "expect: { stored_data: pq-preferred }"),
                "assets[0].expect.stored_data",
            ),
            (
                edit(ASSET_EXPECT, "expect: { key_exchange: classical }"),
                "assets[0].expect.key_exchange",
            ),
            (
                edit(
                    "start: \"scripts/pqc/run-test-server.sh\"",
                    "start: \"make run\"",
                ),
                "assets[0].witness.start",
            ),
            (
                edit("- name: customer-records", "- name: api-tls"),
                "assets[1].name",
            ),
            (
                edit("from: 2030-01-01", "from: 2030-13-01"),
                "assets[0].endpoints[1].from",
            ),
            (format!("polcy: nist\n{SKETCH}"), "polcy"),
        ];
        for (yaml, field) in cases {
            let e = load(&yaml)
                .err()
                .unwrap_or_else(|| panic!("{field}: loaded"));
            assert_eq!(e.field, field, "{e}");
            assert_eq!(e.file, ".pqc-anything/config.yaml");
            assert!(e.to_string().contains(field));
        }
    }

    #[test]
    fn broken_yaml_is_an_error_with_a_line() {
        let e = load("assets: [\n  - name: x\n   paths: [").err().unwrap();
        assert!(e.line.is_some(), "{e}");
        assert!(!e.message.is_empty());
    }

    #[test]
    fn a_dated_endpoint_above_the_asset_expectation_is_allowed() {
        let c = load(SKETCH).unwrap();
        let e = &c.assets[0].endpoints[1];
        assert_eq!(e.expect[&Dimension::KeyExchange], Posture::PqRequired);
        assert_eq!(e.from.as_deref(), Some("2030-01-01"));
        assert_eq!(
            c.assets[0].expect[&Dimension::KeyExchange],
            Posture::PqPreferred
        );
    }

    #[test]
    fn waivers_expire() {
        let waivers = "waivers:\n  - path: \"legacy/**\"\n    algorithm: RSA\n    reason: old\n    owner: bob\n    expires: 2027-01-31\n";
        let tree = MemTree::new(&[(".pqc-anything/waivers.yaml", waivers)]);
        let c = load_control(&tree, None).unwrap();
        assert!(c.waiver_for("legacy/a.go", "RSA", "2027-01-31").is_some());
        assert!(c.waiver_for("legacy/a.go", "RSA", "2027-02-01").is_none());
        assert!(c.waiver_for("legacy/a.go", "ECDSA", "2027-01-01").is_none());
        assert!(c.waiver_for("src/a.go", "RSA", "2027-01-01").is_none());
        for (bad, field) in [
            (
                waivers.replace("owner: bob", "owner: \"\""),
                "waivers[0].owner",
            ),
            (
                waivers.replace("2027-01-31", "2027-02-30"),
                "waivers[0].expires",
            ),
            (
                waivers.replace("    reason: old\n", ""),
                "waivers[0].reason",
            ),
        ] {
            let t = MemTree::new(&[(".pqc-anything/waivers.yaml", &bad)]);
            let e = load_control(&t, None).err().unwrap();
            assert_eq!(
                (e.field.as_str(), e.file.as_str()),
                (field, ".pqc-anything/waivers.yaml")
            );
        }
    }

    #[test]
    fn config_override_replaces_the_tree_file() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("rules")).unwrap();
        std::fs::write(dir.path().join("other.yaml"), "policy: cnsa-2.0\n").unwrap();
        std::fs::write(
            dir.path().join("waivers.yaml"),
            "- {path: \"a/**\", algorithm: RSA, reason: r, owner: o, expires: 2030-01-01}\n",
        )
        .unwrap();
        std::fs::write(dir.path().join("rules/x.yaml"), "rules: []\n").unwrap();
        let tree = MemTree::new(&[
            (".pqc-anything/config.yaml", "policy: nist\n"),
            (".pqc-anything/rules/in-tree.yaml", "rules: []\n"),
        ]);
        let c = load_control(&tree, Some(&dir.path().join("other.yaml"))).unwrap();
        assert_eq!(c.policy.name, "cnsa-2.0");
        assert_eq!(c.min_category, 5);
        assert!(c.waiver_for("a/b.go", "RSA", "2026-12-03").is_some());
        assert_eq!(c.user_rules_yaml.len(), 1);
        assert!(c.user_rules_yaml[0].0.ends_with("x.yaml"));
        assert_eq!(c.user_rules_yaml[0].1, "rules: []\n");
        let missing = load_control(&tree, Some(&dir.path().join("nope.yaml")));
        assert!(missing.is_err());
        // Without an override the tree's rules are collected.
        let c = load_control(&tree, None).unwrap();
        assert_eq!(c.user_rules_yaml[0].0, ".pqc-anything/rules/in-tree.yaml");
    }

    #[test]
    fn a_hand_built_control_works() {
        let mut c = Control::defaults();
        let mut a = Asset::new("x");
        a.paths = vec!["src/**".to_string()];
        c.assets.push(a.clone());
        assert_eq!(c.asset_of("src/a.go"), Some(&a));
        assert_eq!(c.path_class("vendor/x.go"), PathClass::Vendor);
        assert!(!c.present && c.min_category == 1);
    }

    #[test]
    fn an_unreadable_rules_directory_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("c.yaml"), "policy: nist\n").unwrap();
        std::fs::write(dir.path().join("rules"), "not a directory").unwrap();
        let tree = MemTree::new(&[]);
        let e = load_control(&tree, Some(&dir.path().join("c.yaml")))
            .err()
            .unwrap();
        assert!(e.file.ends_with("rules"), "{e}");
    }

    fn w(kind: WitnessKind) -> Witness {
        Witness {
            kind,
            start: "scripts/pqc/w.sh".into(),
            address: None,
            ca: None,
            file: None,
            dimension: None,
            timeout_seconds: None,
        }
    }

    #[test]
    fn witness_limits() {
        use WitnessKind::*;
        assert_eq!(witness_max(&Handshake), Posture::PqRequired);
        assert_eq!(witness_max(&Client), Posture::PqRequired);
        assert_eq!(witness_max(&File), Posture::PqPreferred);
        assert_eq!(witness_max(&Command), Posture::PqPreferred);
        for k in [Handshake, Client] {
            assert!(witness_covers(&w(k.clone()), Dimension::KeyExchange));
            assert!(witness_covers(&w(k.clone()), Dimension::Signature));
            assert!(!witness_covers(&w(k), Dimension::StoredData));
        }
        let f = w(File);
        assert!(witness_covers(&f, Dimension::Signature));
        assert!(!witness_covers(&f, Dimension::KeyExchange));
        assert!(!witness_covers(&f, Dimension::StoredData));
        for d in [
            Dimension::KeyExchange,
            Dimension::Signature,
            Dimension::StoredData,
        ] {
            let mut c = w(Command);
            assert!(!witness_covers(&c, d.clone()), "no dimension covers none");
            c.dimension = Some(d.clone());
            for other in [
                Dimension::KeyExchange,
                Dimension::Signature,
                Dimension::StoredData,
            ] {
                assert_eq!(witness_covers(&c, other.clone()), other == d);
            }
        }
        assert!(is_date("2028-02-29") && !is_date("2027-02-29") && !is_date("2030-13-01"));
        assert!(!is_date("2030-1-01") && !is_date("soon"));
    }

    /// One asset with a witness made of `block` (the witness lines after `start`).
    fn mini(block: &str, expect: &str) -> String {
        format!(
            "protected: [\"scripts/**\"]\nassets:\n  - name: a\n    witness:\n      start: \"scripts/pqc/w.sh\"\n{block}    expect: {expect}\n"
        )
    }

    fn with_witness(block: &str) -> String {
        mini(block, "{}")
    }

    fn field_of(yaml: &str) -> ConfigError {
        load(yaml).err().unwrap_or_else(|| panic!("loaded: {yaml}"))
    }

    #[test]
    fn a_command_witness_loads() {
        let c = load(&with_witness(
            "      kind: command\n      dimension: stored_data\n      timeout_seconds: 3600\n",
        ))
        .unwrap();
        let wit = c.assets[0].witness.as_ref().unwrap();
        assert_eq!(wit.kind, WitnessKind::Command);
        assert_eq!(wit.dimension, Some(Dimension::StoredData));
        assert_eq!(wit.timeout_seconds, Some(3600));
        assert_eq!(DEFAULT_WITNESS_TIMEOUT, 120);
    }

    #[test]
    fn the_witness_kinds_need_their_own_fields() {
        // (witness lines, expected field)
        let cases = [
            ("      kind: command\n", "assets[0].witness.dimension"),
            ("      kind: file\n", "assets[0].witness.file"),
            (
                "      kind: handshake\n      ca: \"testdata/ca.pem\"\n",
                "assets[0].witness.address",
            ),
            (
                "      kind: handshake\n      address: \"127.0.0.1:8443\"\n",
                "assets[0].witness.ca",
            ),
            (
                "      kind: client\n      address: \"127.0.0.1:8443\"\n",
                "assets[0].witness.address",
            ),
            (
                "      kind: command\n      dimension: signature\n      file: \"a.pem\"\n",
                "assets[0].witness.file",
            ),
        ];
        for (block, field) in cases {
            let e = field_of(&with_witness(block));
            assert_eq!(e.field, field, "{e}");
            assert_eq!(e.file, ".pqc-anything/config.yaml");
        }
        // the minimal forms load
        for block in [
            "      kind: client\n",
            "      kind: file\n      file: \"out/cert.pem\"\n",
            "      kind: file\n      file: \"out/cert.pem\"\n      ca: \"out/ca.pem\"\n",
            "      kind: handshake\n      address: \"[::1]:8443\"\n      ca: \"ca.pem\"\n",
            "      kind: handshake\n      address: \"localhost:8443\"\n      ca: \"ca.pem\"\n",
        ] {
            load(&with_witness(block)).unwrap_or_else(|e| panic!("{block}: {e}"));
        }
    }

    #[test]
    fn a_handshake_address_must_be_loopback() {
        for bad in [
            "10.0.0.1:443",
            "example.com:443",
            "127.0.0.1",
            "127.0.0.1:x",
            "[::1]",
        ] {
            let e = field_of(&with_witness(&format!(
                "      kind: handshake\n      address: \"{bad}\"\n      ca: \"ca.pem\"\n"
            )));
            assert_eq!(e.field, "assets[0].witness.address", "{bad}: {e}");
            assert!(e.message.contains("is not a loopback address"), "{e}");
        }
        for good in ["127.0.0.1:1", "[::1]:443", "localhost:8443"] {
            assert!(is_loopback(good), "{good}");
        }
        for bad in [
            "10.0.0.1:443",
            "127.0.0.2:443",
            "localhost.example.com:443",
            "::1:443",
            "localhost",
            "localhost:",
            "localhost:99999",
            "",
        ] {
            assert!(!is_loopback(bad), "{bad}");
        }
    }

    #[test]
    fn the_witness_time_limit_is_one_to_3600_seconds() {
        for bad in ["0", "3601"] {
            let e = field_of(&with_witness(&format!(
                "      kind: client\n      timeout_seconds: {bad}\n"
            )));
            assert_eq!(e.field, "assets[0].witness.timeout_seconds", "{e}");
            assert!(e.message.contains("1 to 3600"), "{e}");
        }
        for ok in ["1", "3600"] {
            load(&with_witness(&format!(
                "      kind: client\n      timeout_seconds: {ok}\n"
            )))
            .unwrap();
        }
    }

    #[test]
    fn a_file_witness_cannot_read_a_high_posture() {
        let file = "      kind: file\n      file: \"out/cert.pem\"\n";
        let e = field_of(&mini(file, "{ signature: pq-required }"));
        assert_eq!(e.field, "assets[0].expect.signature");
        assert!(e.message.contains("cannot read a posture this high"), "{e}");
        load(&mini(file, "{ signature: pq-preferred }")).unwrap();
        // a file witness no longer covers stored data
        let e = field_of(&mini(file, "{ stored_data: pq-preferred }"));
        assert_eq!(e.field, "assets[0].expect.stored_data");
        assert!(e.message.contains("does not cover"), "{e}");
    }

    #[test]
    fn approver_names_are_github_logins() {
        let with =
            |a: &str| SKETCH.replacen("approvers: [alice, bob]", &format!("approvers: [{a}]"), 1);
        assert!(SKETCH.contains("approvers: [alice, bob]"), "sketch changed");
        let long = "a".repeat(40);
        for bad in ["\"a@b\"", "\"-a\"", "alice, \"b c\"", "\"\"", long.as_str()] {
            let e = field_of(&with(bad));
            assert!(e.field.starts_with("approvers["), "{bad}: {e}");
        }
        assert_eq!(field_of(&with("\"a@b\"")).field, "approvers[0]");
        assert_eq!(field_of(&with("alice, \"b c\"")).field, "approvers[1]");
        let ok = "a".repeat(39);
        let c = load(&with(&format!("A1, a-b, {ok}"))).unwrap();
        assert_eq!(c.approvers.len(), 3);
    }

    #[test]
    fn protected_paths_follow_the_globs() {
        let c = load(SKETCH).unwrap();
        assert!(c.is_protected("scripts/pqc/run-test-server.sh"));
        assert!(!c.is_protected("src/main.rs"));
        assert!(!Control::defaults().is_protected("scripts/pqc/run-test-server.sh"));
    }
}
