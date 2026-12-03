//! Direct dependencies named in a manifest, and the ones the ontology knows.
use crate::model::CapabilityValue;
use crate::model::{Evidence, Finding, Kind, Primitive};
use crate::ontology::Ontology;
use crate::scan::groups::{At, capability};
use crate::scan::stack::key_lines;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dep {
    /// The ontology's spelling: `go`, `crates`, `npm` or `pypi`.
    pub ecosystem: String,
    pub package: String,
    pub path: String,
    pub line: u32,
}

/// Direct dependencies of go.mod (without `// indirect`), Cargo.toml (`dependencies`,
/// `dev-dependencies`, `build-dependencies`, `workspace.dependencies`), package.json
/// (`dependencies`, `devDependencies`), requirements*.txt and pyproject.toml (`[project]
/// dependencies`). Lock files are never read. A manifest that does not parse gives `Err` with a
/// fixed text, so it is not taken for one with no dependencies.
/// shortcut: `[target.*.dependencies]`, Poetry tables and optional dependencies are not read;
/// add them when a repository needs it.
pub fn direct_dependencies(path: &str, text: &str) -> Result<Vec<Dep>, String> {
    let name = path.rsplit('/').next().unwrap_or(path);
    let (eco, found): (&str, Option<Vec<(String, u32)>>) = match name {
        "go.mod" => ("go", Some(go_mod(text))),
        "Cargo.toml" => ("crates", cargo(text)),
        "package.json" => ("npm", npm(text)),
        "pyproject.toml" => ("pypi", pyproject(text)),
        n if n.starts_with("requirements") && n.ends_with(".txt") => {
            ("pypi", Some(requirements(text)))
        }
        _ => return Ok(vec![]),
    };
    let found = found.ok_or_else(|| "manifest not parsed".to_string())?;
    Ok(found
        .into_iter()
        .map(|(package, line)| Dep {
            ecosystem: eco.to_string(),
            package,
            path: path.to_string(),
            line,
        })
        .collect())
}

fn go_mod(text: &str) -> Vec<(String, u32)> {
    let (mut out, mut in_block) = (vec![], false);
    for (i, raw) in text.lines().enumerate() {
        let (code, comment) = raw.split_once("//").unwrap_or((raw, ""));
        let l = code.trim();
        let spec = if in_block {
            if l == ")" {
                in_block = false;
                continue;
            }
            l
        } else if l.strip_prefix("require").map(str::trim) == Some("(") {
            in_block = true;
            continue;
        } else if let Some(s) = l.strip_prefix("require ") {
            s
        } else {
            continue;
        };
        if let (Some(m), false) = (
            spec.split_whitespace().next(),
            comment.trim().starts_with("indirect"),
        ) {
            out.push((m.to_string(), i as u32 + 1));
        }
    }
    out
}

fn cargo(text: &str) -> Option<Vec<(String, u32)>> {
    let Ok(doc) = text.parse::<toml::Table>() else {
        return None;
    };
    let lines = key_lines(text);
    let tables = ["dependencies", "dev-dependencies", "build-dependencies"]
        .map(|k| doc.get(k))
        .into_iter()
        .chain([doc.get("workspace").and_then(|w| w.get("dependencies"))]);
    let mut out = vec![];
    for (key, dep) in tables.flatten().filter_map(|t| t.as_table()).flatten() {
        let package = dep.get("package").and_then(|p| p.as_str()).unwrap_or(key);
        out.push((
            package.to_string(),
            lines.get(key.as_str()).copied().unwrap_or(1),
        ));
    }
    Some(out)
}

fn npm(text: &str) -> Option<Vec<(String, u32)>> {
    let Ok(doc) = serde_json::from_str::<serde_json::Value>(text) else {
        return None;
    };
    let lines = key_lines(text);
    Some(
        ["dependencies", "devDependencies"]
            .iter()
            .filter_map(|k| doc.get(*k)?.as_object())
            .flatten()
            .map(|(name, _)| (name.clone(), lines.get(name.as_str()).copied().unwrap_or(1)))
            .collect(),
    )
}

/// The package name at the start of a PEP 508 requirement such as `paramiko[gssapi]==3.4`.
fn pep508_name(s: &str) -> &str {
    let end = s
        .find(|c: char| !(c.is_ascii_alphanumeric() || "._-".contains(c)))
        .unwrap_or(s.len());
    // `git+https://…` and `file:x` are not names.
    if s[end..].starts_with(['+', ':', '/']) {
        return "";
    }
    &s[..end]
}

fn pyproject(text: &str) -> Option<Vec<(String, u32)>> {
    let Ok(doc) = text.parse::<toml::Table>() else {
        return None;
    };
    let lines = key_lines(text);
    Some(
        doc.get("project")
            .and_then(|p| p.get("dependencies")?.as_array())
            .into_iter()
            .flatten()
            .filter_map(|d| d.as_str())
            .map(|d| pep508_name(d.trim()))
            .filter(|n| !n.is_empty())
            .map(|n| (n.to_string(), lines.get(n).copied().unwrap_or(1)))
            .collect(),
    )
}

fn requirements(text: &str) -> Vec<(String, u32)> {
    text.lines()
        .enumerate()
        .filter_map(|(i, l)| {
            let l = l.trim();
            let name = pep508_name(l);
            // An option (`-r`, `-e`), a comment or a URL has no name before its first symbol.
            (!l.starts_with(['-', '#']) && !name.is_empty())
                .then(|| (name.to_string(), i as u32 + 1))
        })
        .collect()
}

// Go packages are found by the source rules, because go.mod names modules, not packages.
/// A finding for each dependency the ontology lists: `dep-pqc-library` or `dep-legacy-bearing`.
pub fn dependency_findings(deps: &[Dep], ont: &Ontology) -> Vec<Finding> {
    let mut out = vec![];
    for d in deps {
        let at = At {
            path: &d.path,
            line: d.line,
            function: None,
            evidence: Evidence::Manifest,
            observers: &[], // the design names no witness or probe for a dependency
        };
        let base = Finding {
            kind: Kind::Dependency,
            capability: None,
            capability_source: None,
            primitive: Primitive::Protocol,
            ..capability(&at, "", &d.package, CapabilityValue::Unknown, "")
        };
        if let Some(lib) = ont.library(&d.ecosystem, &d.package) {
            let primitive = lib
                .provides
                .first()
                .and_then(|a| ont.algorithm(a))
                .map_or(Primitive::KeyEstablishment, |a| a.primitive.clone());
            out.push(Finding {
                rule: "dep-pqc-library".to_string(),
                primitive,
                ..base.clone()
            });
        }
        if ont.legacy_bearing(&d.ecosystem, &d.package) {
            out.push(Finding {
                rule: "dep-legacy-bearing".to_string(),
                ..base
            });
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(path: &str, text: &str) -> Vec<(String, u32)> {
        direct_dependencies(path, text)
            .unwrap()
            .into_iter()
            .map(|d| (d.package, d.line))
            .collect()
    }

    fn pair(n: &str, l: u32) -> (String, u32) {
        (n.to_string(), l)
    }

    #[test]
    fn direct_dependencies_are_read() {
        let gomod = "module m\n\ngo 1.24\n\nrequire (\n\tgithub.com/a/b v1.0.0\n\tgithub.com/c/d v1.1.0 // indirect\n)\n\nrequire golang.org/x/crypto v0.30.0\nreplace x => y\n";
        assert_eq!(
            names("go.mod", gomod),
            [pair("github.com/a/b", 6), pair("golang.org/x/crypto", 10)]
        );
        let cargo = "[package]\nname = \"a\"\n\n[dependencies]\nserde = \"1\"\nrustls = { version = \"0.23\" }\n\n[dev-dependencies]\ntempfile = \"3\"\n\n[dependencies.ssh2]\nversion = \"0.9\"\n";
        let mut got = names("sub/Cargo.toml", cargo);
        got.sort();
        assert_eq!(
            got,
            [
                pair("rustls", 6),
                pair("serde", 5),
                pair("ssh2", 11),
                pair("tempfile", 9)
            ]
        );
        let pkg = "{\n  \"dependencies\": {\n    \"jsonwebtoken\": \"9\",\n    \"@a/b\": \"1\"\n  },\n  \"devDependencies\": {\n    \"left-pad\": \"1\"\n  }\n}";
        assert_eq!(
            names("package.json", pkg),
            [
                pair("jsonwebtoken", 3),
                pair("@a/b", 4),
                pair("left-pad", 7)
            ]
        );
        let req = "# tools\n-r base.txt\nparamiko==3.4\n\nrequests[security]>=2 ; python_version > '3'\ngit+https://x/y.git\n";
        assert_eq!(
            names("requirements-dev.txt", req),
            [pair("paramiko", 3), pair("requests", 5)]
        );
        let py =
            "[project]\nname = \"a\"\ndependencies = [\n  \"PyJWT>=2\",\n  'cryptography',\n]\n";
        assert_eq!(
            names("pyproject.toml", py),
            [pair("PyJWT", 4), pair("cryptography", 5)]
        );
        let d = &direct_dependencies("a/go.mod", gomod).unwrap()[0];
        assert_eq!((d.ecosystem.as_str(), d.path.as_str()), ("go", "a/go.mod"));
        assert_eq!(
            direct_dependencies("a/Cargo.toml", cargo).unwrap()[0].ecosystem,
            "crates"
        );
        assert_eq!(
            direct_dependencies("package.json", pkg).unwrap()[0].ecosystem,
            "npm"
        );
        assert_eq!(
            direct_dependencies("requirements.txt", req).unwrap()[0].ecosystem,
            "pypi"
        );
    }

    #[test]
    fn lock_files_and_broken_manifests_are_told_apart() {
        assert!(names("Cargo.lock", "[[package]]\nname = \"x\"\n").is_empty());
        assert!(names("package-lock.json", "{\"dependencies\": {\"a\": {}}}").is_empty());
        // No dependencies is `Ok` and empty; text that does not parse is `Err` with a fixed text.
        for (p, ok) in [
            ("Cargo.toml", "[package]\nname = \"a\"\n"),
            ("package.json", "{}"),
            ("pyproject.toml", "[project]\nname = \"a\"\n"),
        ] {
            assert_eq!(direct_dependencies(p, ok), Ok(vec![]), "{p}");
        }
        for (p, junk) in [
            ("Cargo.toml", "[dependencies\nserde = 1"),
            ("package.json", "{\"dependencies\": 3"),
            ("pyproject.toml", "[[["),
            ("sub/Cargo.toml", "\u{0}"),
        ] {
            assert_eq!(
                direct_dependencies(p, junk),
                Err("manifest not parsed".to_string()),
                "{p}"
            );
        }
        // go.mod and requirements.txt are read line by line and never fail; none of it panics.
        for p in ["go.mod", "requirements.txt"] {
            for junk in ["", "\u{0}\u{0}", "require (\n(\n", "-", "=="] {
                assert!(direct_dependencies(p, junk).is_ok(), "{p}");
            }
        }
    }

    #[test]
    fn go_modules_do_not_match_package_entries() {
        let ont = Ontology::embedded();
        let deps = direct_dependencies("go.mod", "require golang.org/x/crypto v0.30.0\n").unwrap();
        assert_eq!(deps[0].package, "golang.org/x/crypto");
        assert!(dependency_findings(&deps, &ont).is_empty());
        // The ontology entry is a package, so it matches when a package is named.
        let ssh = Dep {
            package: "golang.org/x/crypto/ssh".into(),
            ..deps[0].clone()
        };
        assert_eq!(dependency_findings(&[ssh], &ont).len(), 1);
    }

    #[test]
    fn only_ontology_libraries_are_findings() {
        let ont = Ontology::embedded();
        let dep = |eco: &str, p: &str| Dep {
            ecosystem: eco.into(),
            package: p.into(),
            path: "package.json".into(),
            line: 4,
        };
        let f = dependency_findings(&[dep("npm", "jsonwebtoken"), dep("npm", "left-pad")], &ont);
        assert_eq!(f.len(), 1);
        assert_eq!(
            (f[0].matched.as_str(), f[0].rule.as_str()),
            ("jsonwebtoken", "dep-legacy-bearing")
        );
        assert_eq!(
            (f[0].kind.clone(), f[0].evidence.clone()),
            (Kind::Dependency, Evidence::Manifest)
        );
        assert!(f[0].observers.is_empty()); // the design names no observer for a dependency
        assert_eq!((f[0].path.as_str(), f[0].line), ("package.json", 4));
        let f = dependency_findings(&[dep("crates", "libcrux-ml-kem")], &ont);
        assert_eq!(
            (f[0].rule.as_str(), f[0].matched.as_str()),
            ("dep-pqc-library", "libcrux-ml-kem")
        );
        assert_eq!(f[0].primitive, Primitive::KeyEstablishment);
        // The ecosystem counts: `jsonwebtoken` is listed for npm and crates, `cryptography` for pypi only.
        assert!(
            dependency_findings(
                &[dep("go", "jsonwebtoken"), dep("npm", "cryptography")],
                &ont
            )
            .is_empty()
        );
    }
}
