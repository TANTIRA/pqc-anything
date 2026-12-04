//! The CycloneDX 1.7 CBOM: one `cryptographic-asset` component per distinct (algorithm, key size).
//! Schema: https://raw.githubusercontent.com/CycloneDX/specification/master/schema/bom-1.7.schema.json
//! (id http://cyclonedx.org/schema/bom-1.7.schema.json). Names taken from it: `bomFormat`,
//! `specVersion`, `version`, `metadata.timestamp`, `components[].type` ("cryptographic-asset"),
//! `bom-ref`, `name`, `cryptoProperties.assetType` ("algorithm"), `.algorithmProperties`
//! {`primitive`, `parameterSetIdentifier`, `nistQuantumSecurityLevel` (0 to 6)}, and
//! `evidence.occurrences[]` {`location`, `line`}.
use crate::model::{KeySize, Kind, Primitive};
use crate::ontology::Ontology;
use crate::pcap::Analysis;
use crate::probe::Row;
use crate::probe::check::unreadable;
use crate::probe::ssh::MARKERS;
use crate::report::text::{negotiated, shown_path, unread, word};
use crate::scan::ScanResult;
use anyhow::bail;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

pub fn cbom(r: &ScanResult, ont: &Ontology) -> Value {
    let mut groups = BTreeMap::new();
    for f in &r.findings {
        let Some(name) = f.algorithm.as_deref() else {
            continue;
        };
        if matches!(f.kind, Kind::Capability | Kind::Dependency) {
            continue;
        }
        let size = match f.key_size {
            Some(KeySize::Bits(n)) => Some(n),
            _ => None,
        };
        groups
            .entry((name, size))
            .or_insert_with(BTreeSet::new)
            .insert((&f.path, f.line));
    }
    let components: Vec<Value> = groups
        .into_iter()
        .map(|((name, size), places)| {
            let occurrences = places
                .into_iter()
                .map(|(location, line)| json!({ "location": location, "line": line }))
                .collect();
            component(ont, name, size, occurrences)
        })
        .collect();
    bom(Some(&r.as_of), components)
}

/// One component per algorithm a probe observed; occurrences "tls://host:port" or "ssh://host:port".
pub fn probe_cbom(rows: &[Row], as_of: &str, ont: &Ontology) -> Value {
    let mut groups: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for row in rows {
        let (scheme, names): (_, Vec<&String>) = match (&row.tls, &row.ssh) {
            (Some(t), _) => (
                "tls",
                [&t.key_exchange.algorithm, &t.signature.algorithm]
                    .into_iter()
                    .flatten()
                    .chain(&t.chain)
                    .collect(),
            ),
            (_, Some(s)) => (
                "ssh",
                s.pq_kex
                    .iter()
                    .chain(&s.kex)
                    .chain(&s.host_key)
                    .filter(|n| !MARKERS.contains(&n.as_str()))
                    .collect(),
            ),
            _ => continue,
        };
        for n in names {
            groups
                .entry(n.clone())
                .or_default()
                .insert(format!("{scheme}://{}", row.endpoint));
        }
    }
    let components = groups
        .iter()
        .map(|(name, places)| {
            let occurrences = places.iter().map(|l| json!({ "location": l })).collect();
            component(ont, name, None, occurrences)
        })
        .collect();
    let mut bom = bom(Some(as_of), components);
    // Nothing is skipped silently: an endpoint that could not be read is named in the BOM.
    let props: Vec<Value> = rows
        .iter()
        .filter(|r| unreadable(r))
        .map(|r| {
            let why = r.error.as_deref().unwrap_or("nothing could be assessed");
            json!({ "name": "pqc-anything:not-assessed", "value": format!("{}: {why}", r.endpoint) })
        })
        .collect();
    if !props.is_empty() {
        bom["metadata"]["properties"] = props.into();
    }
    bom
}

fn component(ont: &Ontology, name: &str, size: Option<u32>, occurrences: Vec<Value>) -> Value {
    let a = ont.algorithm(name);
    let primitive = match a.map(|a| (&a.primitive, a.quantum_vulnerable)) {
        Some((Primitive::KeyEstablishment, true)) => "key-agree",
        Some((Primitive::KeyEstablishment, false)) => "kem",
        Some((Primitive::PublicKeyEncryption, _)) => "pke",
        Some((Primitive::Signature, _)) => "signature",
        Some((Primitive::Hash, _)) => "hash",
        Some((Primitive::SymmetricCipher | Primitive::Protocol, _)) => "other",
        None => "unknown",
    };
    let mut props = json!({ "primitive": primitive });
    if let Some(n) = size {
        props["parameterSetIdentifier"] = n.to_string().into();
    }
    // A quantum-vulnerable algorithm meets no NIST category: the schema's 0.
    let level = a.and_then(|a| a.category.or(a.quantum_vulnerable.then_some(0)));
    if let Some(l) = level {
        props["nistQuantumSecurityLevel"] = l.into();
    }
    let bom_ref = match size {
        Some(n) => format!("crypto/algorithm/{name}/{n}"),
        None => format!("crypto/algorithm/{name}"),
    };
    json!({
        "type": "cryptographic-asset",
        "bom-ref": bom_ref,
        "name": name,
        "cryptoProperties": { "assetType": "algorithm", "algorithmProperties": props },
        "evidence": { "occurrences": occurrences },
    })
}

fn bom(as_of: Option<&str>, components: Vec<Value>) -> Value {
    // No serialNumber (optional in the schema, and a random one would break repeatability); the
    // timestamp is the `--as-of` date, and a capture has none.
    let metadata = match as_of {
        Some(d) => json!({ "timestamp": format!("{d}T00:00:00Z") }),
        None => json!({}),
    };
    json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.7",
        "version": 1,
        "metadata": metadata,
        "components": components,
    })
}

/// One component per name a capture negotiated (key exchange and signature), sorted by name.
/// Offered-only names are not listed. Sessions and counts the tool could not read are named in
/// `metadata.properties`, in the words of the text output.
pub fn pcap_cbom(a: &Analysis, ont: &Ontology) -> Value {
    let mut groups: BTreeMap<&str, BTreeSet<(String, u64)>> = BTreeMap::new();
    for s in &a.sessions {
        for n in [&s.key_exchange, &s.signature].into_iter().flatten() {
            groups.entry(&n.name).or_default().insert((
                format!("{}://{}", word(&s.protocol), s.server),
                s.first_packet,
            ));
        }
    }
    let components = groups
        .into_iter()
        .map(|(name, places)| {
            let occurrences = places
                .into_iter()
                .map(|(location, packet)| {
                    json!({ "location": location, "additionalContext": format!("packet {packet}") })
                })
                .collect();
            component(ont, name, None, occurrences)
        })
        .collect();
    let mut bom = bom(None, components);
    let mut gaps = Vec::new();
    for s in &a.sessions {
        for (what, n) in [
            ("key_exchange", &s.key_exchange),
            ("signature", &s.signature),
        ] {
            if n.is_none() {
                gaps.push(format!(
                    "#{} {} -> {}: {}",
                    s.first_packet,
                    s.client,
                    s.server,
                    negotiated(what, n, s).trim_start()
                ));
            }
        }
    }
    gaps.extend(
        unread(&a.counts)
            .into_iter()
            .filter(|(n, _)| *n > 0)
            .map(|(n, what)| format!("{n} {what}")),
    );
    gaps.extend(a.error.iter().map(|e| format!("error: {e}")));
    if !gaps.is_empty() {
        let props: Vec<Value> = gaps
            .into_iter()
            .map(|g| json!({ "name": "pqc-anything:not-assessed", "value": g }))
            .collect();
        bom["metadata"]["properties"] = props.into();
    }
    bom
}

/// An output file (`--cbom`, `--sarif`, `fix --out`), checked and opened once before the command
/// runs. The report goes through this open handle, so a link put at the path after the check is
/// never followed.
pub struct OutputFile {
    file: std::fs::File,
    /// The canonical parent directory joined with the file name.
    path: PathBuf,
    shown: String,
    created: bool,
    written: bool,
}

impl OutputFile {
    /// Replaces the file's content with `bytes`, through the handle opened by the check.
    pub fn write(mut self, bytes: &[u8]) -> anyhow::Result<()> {
        use std::io::Write;
        let file = &mut self.file;
        file.set_len(0)
            .and_then(|()| file.write_all(bytes))
            .map_err(|e| {
                anyhow::anyhow!(
                    "cannot write {}: {e}; check that you can write there",
                    self.shown
                )
            })?;
        self.written = true;
        Ok(())
    }

    /// True when `other` was opened on this same file, by another name too.
    pub fn same_file(&self, other: &Self) -> bool {
        self.is_at(&other.path, false)
    }

    /// True when `p` names the open file. `follow` follows a final link in `p`.
    #[cfg(unix)]
    fn is_at(&self, p: &Path, follow: bool) -> bool {
        use std::os::unix::fs::MetadataExt;
        let m = if follow {
            std::fs::metadata(p)
        } else {
            std::fs::symlink_metadata(p)
        };
        matches!((self.file.metadata(), m), (Ok(a), Ok(b)) if (a.dev(), a.ino()) == (b.dev(), b.ino()))
    }

    // Off unix the canonical path of an existing file holds the name as the disk holds it, and the
    // compare ignores case as NTFS does, so a name that differs only in case is caught.
    // shortcut: no file identity off unix, so a hard link is not caught; upgrade when a user needs it.
    #[cfg(not(unix))]
    fn is_at(&self, p: &Path, follow: bool) -> bool {
        let _ = follow;
        let lower = |p: &Path| p.to_string_lossy().to_lowercase();
        matches!(
            (std::fs::canonicalize(&self.path), std::fs::canonicalize(p)),
            (Ok(a), Ok(b)) if lower(&a) == lower(&b)
        )
    }
}

impl Drop for OutputFile {
    /// A file this run made and never filled goes away, unless its name now means another file.
    fn drop(&mut self) {
        if self.created && !self.written && self.is_at(&self.path, false) {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

/// An output file (`flag` names it in the messages) never lands in the directory being read:
/// refuse one that would. Returns the open file.
// shortcut: std has no openat, so a parent directory swapped for a link between the check and
// the open is not closed; the second look below catches a swap still in place. An output
// directory whose ancestors other users can write is out of scope (README "Limits").
pub fn check_output_target(root: &Path, file: &Path, flag: &str) -> anyhow::Result<OutputFile> {
    let root = std::fs::canonicalize(root)?;
    let inside = || {
        anyhow::anyhow!(
            "{flag} {}: is inside the directory being read; write it outside that directory",
            shown_path(file)
        )
    };
    let target = target_path(file, flag)?;
    if target.starts_with(&root) {
        return Err(inside());
    }
    let out = open_output(target, file, flag)?;
    match std::fs::canonicalize(&out.path) {
        Ok(p) if p.starts_with(&root) => Err(inside()),
        Ok(p) if out.is_at(&p, false) => Ok(out),
        _ => bail!(
            "{flag} {}: changed while it was opened; run the command again",
            shown_path(file)
        ),
    }
}

/// `pcap` has no tree: the output file must not be the capture itself, by path or by file
/// identity (a hard link, a name that differs only in case). Returns the open file.
pub fn check_pcap_output_target(capture: &Path, file: &Path) -> anyhow::Result<OutputFile> {
    let out = open_output(target_path(file, "--cbom")?, file, "--cbom")?;
    if out.is_at(capture, true) {
        bail!(
            "--cbom {}: is the capture file itself; write the CBOM to another file",
            shown_path(file)
        );
    }
    Ok(out)
}

/// The file must have an existing parent directory. Returns the canonical parent joined with the
/// file name.
fn target_path(file: &Path, flag: &str) -> anyhow::Result<PathBuf> {
    let parent = match file.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let Ok(parent) = std::fs::canonicalize(parent) else {
        bail!(
            "{flag} {}: the directory {} does not exist; create it, or write to a directory that exists",
            shown_path(file),
            shown_path(parent)
        );
    };
    let Some(name) = file.file_name() else {
        bail!("{flag} {}: not a file name; name a file", shown_path(file));
    };
    Ok(parent.join(name))
}

/// Opens `target` for writing without truncating it: a new file, or the existing one. On unix a
/// final symbolic link is never followed and the open file must have one name. The open file
/// must be a regular file.
fn open_output(target: PathBuf, file: &Path, flag: &str) -> anyhow::Result<OutputFile> {
    let shown = shown_path(file);
    let (mut new, mut old) = (std::fs::OpenOptions::new(), std::fs::OpenOptions::new());
    new.write(true).create_new(true);
    old.write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // A FIFO with no reader fails at once instead of blocking the open.
        new.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        old.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    // shortcut: off unix the link check is by name before the open, so a link put there between
    // the two is followed (README "Limits"); upgrade to an open that refuses a reparse point.
    #[cfg(not(unix))]
    if std::fs::symlink_metadata(&target).is_ok_and(|m| m.is_symlink()) {
        bail!("{flag} {shown}: is a symbolic link; write to a regular file");
    }
    let (opened, created) = match new.open(&target) {
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => (old.open(&target), false),
        r => (r, true),
    };
    let opened = opened.map_err(|e| match std::fs::symlink_metadata(&target) {
        Ok(m) if m.is_symlink() => {
            anyhow::anyhow!("{flag} {shown}: is a symbolic link; write to a regular file")
        }
        Ok(m) if !m.is_file() => {
            anyhow::anyhow!("{flag} {shown}: is not a regular file; write to a regular file")
        }
        _ => anyhow::anyhow!("cannot write {shown}: {e}; check that you can write there"),
    })?;
    // Built before the checks below, so a file made here is removed when one fails.
    let out = OutputFile {
        file: opened,
        path: target,
        shown,
        created,
        written: false,
    };
    let meta = out.file.metadata().map_err(|e| {
        anyhow::anyhow!(
            "{flag} {}: cannot read what was opened: {e}; check that you can read it",
            out.shown
        )
    })?;
    if !meta.is_file() {
        bail!(
            "{flag} {}: is not a regular file; write to a regular file",
            out.shown
        );
    }
    // Another name for the file may lie inside the tree, or be the capture.
    #[cfg(unix)]
    if std::os::unix::fs::MetadataExt::nlink(&meta) > 1 {
        bail!(
            "{flag} {}: has other hard links; write to a new file",
            out.shown
        );
    }
    Ok(out)
}

#[cfg(all(test, unix))]
mod tests {
    use super::check_output_target;

    /// F1: a link put at the path after the check is not followed; the report goes to the file
    /// the check opened.
    #[test]
    fn a_link_swapped_in_after_the_check_is_not_followed() {
        let dir = tempfile::tempdir().unwrap();
        let (tree, out_dir) = (dir.path().join("tree"), dir.path().join("out"));
        std::fs::create_dir_all(&tree).unwrap();
        std::fs::create_dir_all(&out_dir).unwrap();
        let victim = tree.join("victim.txt");
        std::fs::write(&victim, b"untouched").unwrap();
        let path = out_dir.join("r.json");
        for existing in [false, true] {
            if existing {
                std::fs::write(&path, b"old").unwrap();
            }
            let out = check_output_target(&tree, &path, "--cbom").unwrap();
            std::fs::remove_file(&path).unwrap();
            std::os::unix::fs::symlink(&victim, &path).unwrap();
            out.write(b"report").unwrap();
            assert_eq!(std::fs::read(&victim).unwrap(), b"untouched");
            std::fs::remove_file(&path).unwrap();
        }
    }

    /// A refused or unused output leaves an existing file as it was and removes a new one.
    #[test]
    fn an_unused_output_keeps_an_old_file_and_removes_a_new_one() {
        let dir = tempfile::tempdir().unwrap();
        let (tree, out_dir) = (dir.path().join("tree"), dir.path().join("out"));
        std::fs::create_dir_all(&tree).unwrap();
        std::fs::create_dir_all(&out_dir).unwrap();
        let new = out_dir.join("new.json");
        drop(check_output_target(&tree, &new, "--cbom").unwrap());
        assert!(!new.exists());
        let old = out_dir.join("old.json");
        std::fs::write(&old, b"keep").unwrap();
        drop(check_output_target(&tree, &old, "--cbom").unwrap());
        assert_eq!(std::fs::read(&old).unwrap(), b"keep");
    }
}
