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
use std::path::Path;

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

/// An output file (`flag` names it in the messages) never lands in the directory being read:
/// refuse one that would.
/// Returns the canonical path of the file.
pub fn check_output_target(
    root: &Path,
    file: &Path,
    flag: &str,
) -> anyhow::Result<std::path::PathBuf> {
    let target = check_target_file(file, flag)?;
    if target.starts_with(std::fs::canonicalize(root)?) {
        bail!(
            "{flag} {}: is inside the directory being read; write it outside that directory",
            shown_path(file)
        );
    }
    Ok(target)
}

/// `pcap` has no tree: the output file must not be the capture itself, by path or, when the
/// output exists, by file identity (a hard link, a name that differs only in case).
pub fn check_pcap_output_target(capture: &Path, file: &Path) -> anyhow::Result<()> {
    let target = check_target_file(file, "--cbom")?;
    let Ok(cap) = std::fs::canonicalize(capture) else {
        return Ok(());
    };
    let same = cap == target || same_file(&cap, &target);
    if same {
        bail!(
            "--cbom {}: is the capture file itself; write the CBOM to another file",
            shown_path(file)
        );
    }
    Ok(())
}

#[cfg(unix)]
fn same_file(a: &Path, b: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    match (std::fs::metadata(a), std::fs::metadata(b)) {
        (Ok(a), Ok(b)) => (a.dev(), a.ino()) == (b.dev(), b.ino()),
        _ => false,
    }
}

// Off unix the canonical path of an existing file has the name as the disk holds it, so a name
// that differs only in case is caught.
// shortcut: no file identity off unix, so a hard link is not caught; upgrade when a user needs it.
#[cfg(not(unix))]
fn same_file(a: &Path, b: &Path) -> bool {
    matches!((std::fs::canonicalize(a), std::fs::canonicalize(b)), (Ok(a), Ok(b)) if a == b)
}

/// An existing file with other hard links may be a name for a file inside the tree.
#[cfg(unix)]
fn has_other_links(file: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(file).is_ok_and(|m| m.is_file() && m.nlink() > 1)
}

// shortcut: same limit as `same_file` above; add it with Windows CI (Plan 8).
#[cfg(not(unix))]
fn has_other_links(_: &Path) -> bool {
    false
}

/// The file must have an existing parent directory and not be a symbolic link. Returns its
/// canonical path.
fn check_target_file(file: &Path, flag: &str) -> anyhow::Result<std::path::PathBuf> {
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
    // A symbolic link could point into the tree whatever its own directory is.
    if std::fs::symlink_metadata(file).is_ok_and(|m| m.is_symlink()) {
        bail!(
            "{flag} {}: is a symbolic link; write to a regular file",
            shown_path(file)
        );
    }
    if has_other_links(file) {
        bail!(
            "{flag} {}: has other hard links; write to a new file",
            shown_path(file)
        );
    }
    Ok(parent.join(name))
}
