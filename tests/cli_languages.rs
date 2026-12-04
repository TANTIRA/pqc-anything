//! Syntax rules per language, read through the CLI on small fixtures.
use serde_json::Value;
use std::path::Path;
use std::process::Command;

const LANG: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/lang");

fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(from).unwrap() {
        let e = e.unwrap();
        let (src, dst) = (e.path(), to.join(e.file_name()));
        if e.file_type().unwrap().is_dir() {
            copy_dir(&src, &dst);
        } else {
            std::fs::copy(&src, &dst).unwrap();
        }
    }
}

/// A copy of `tests/fixtures/lang/<name>`, so the scan writes nothing into the repository.
fn fixture(name: &str) -> tempfile::TempDir {
    let t = tempfile::tempdir().unwrap();
    copy_dir(&Path::new(LANG).join(name), t.path());
    t
}

fn scan_json(dir: &Path) -> Value {
    let out = Command::new(env!("CARGO_BIN_EXE_pqc-anything"))
        .arg("scan")
        .arg(dir)
        .args(["--as-of", "2026-12-04", "--json"])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).unwrap()
}

fn findings(v: &Value) -> &Vec<Value> {
    v["findings"].as_array().unwrap()
}

/// The rule id and line of every finding of `scan --json`, sorted.
fn rules_found(dir: &Path) -> Vec<(String, u32)> {
    let v = scan_json(dir);
    let mut out: Vec<(String, u32)> = findings(&v)
        .iter()
        .map(|f| {
            let line = f["line"].as_u64().unwrap() as u32;
            (f["rule"].as_str().unwrap().to_string(), line)
        })
        .collect();
    out.sort();
    out
}

fn found(list: &[(&str, u32)]) -> Vec<(String, u32)> {
    let mut out: Vec<_> = list.iter().map(|(r, l)| (r.to_string(), *l)).collect();
    out.sort();
    out
}

#[test]
fn java_positive_and_negative() {
    let t = fixture("java/positive");
    assert_eq!(
        rules_found(t.path()),
        found(&[
            ("java-rsa-key-pair", 11),
            ("java-ecdsa-signature", 12),
            ("java-ml-kem", 13),
            ("java-spec-ml-kem-768", 14),
            ("java-md5", 15),
            ("java-cipher-selection", 16),
            ("java-x25519", 17),
            ("java-x448", 18),
            ("java-spec-x25519", 19),
            ("java-ed25519", 20),
            ("java-spec-ed448", 21),
        ])
    );

    let t = fixture("java/negative");
    let v = scan_json(t.path());
    let bad: Vec<_> = findings(&v)
        .iter()
        .filter(|f| f["kind"] == "legacy-use" || f["kind"] == "selection")
        .collect();
    assert!(bad.is_empty(), "{bad:#?}");
    let notes = v["not_assessed"].to_string();
    assert!(
        !notes.contains("Java") && !notes.contains(".java"),
        "{notes}"
    );
}

/// No legacy use, selection or capability, and no "only screened" note for the language.
fn assert_clean(name: &str, lang: &str, ext: &str) {
    let t = fixture(name);
    let v = scan_json(t.path());
    let bad: Vec<_> = findings(&v)
        .iter()
        .filter(|f| f["kind"] != "pqc-use")
        .collect();
    assert!(bad.is_empty(), "{bad:#?}");
    let notes = v["not_assessed"].to_string();
    assert!(
        !notes.contains(&format!("only screened: {lang}")) && !notes.contains(ext),
        "{notes}"
    );
}

#[test]
fn c_positive_and_negative() {
    let t = fixture("c/positive");
    assert_eq!(
        rules_found(t.path()),
        found(&[
            ("tls-groups", 8),
            ("tls-groups", 8),
            ("c-evp-rsa-gen", 9),
            ("c-pkey-ctx-new-id-ec", 10),
            ("c-pkey-q-keygen-selection", 11),
            ("c-md5", 12),
            ("c-3des", 13),
            ("c-oqs-ml-kem-768", 14),
            ("c-oqs-sig-selection", 15),
            ("c-ecdh", 16),
        ])
    );
    assert_clean("c/negative", "C", ".c");
}

#[test]
fn cpp_positive_and_negative() {
    let t = fixture("cpp/positive");
    assert_eq!(
        rules_found(t.path()),
        found(&[
            ("c-pkey-q-keygen-ml-dsa-65", 7),
            ("tls-groups", 12),
            ("c-ecdsa", 13),
            ("c-pkey-from-name-x25519", 14),
            ("c-rsa-generate-key-ex", 15),
            ("c-aes-128", 16),
        ])
    );
    assert_clean("cpp/negative", "C++", ".cpp");
}

#[test]
fn csharp_positive_and_negative() {
    let t = fixture("csharp/positive");
    assert_eq!(
        rules_found(t.path()),
        found(&[
            ("csharp-rsa-create", 10),
            ("csharp-ecdsa-create", 11),
            ("csharp-md5", 12),
            ("csharp-3des", 13),
            ("csharp-ml-kem-768", 14),
            ("csharp-ml-kem-selection", 15),
            ("csharp-aes-selection", 16),
            ("csharp-rsa-provider", 17),
            ("csharp-sha1", 18),
            ("csharp-des", 19),
            ("csharp-rc2", 20),
            ("csharp-dsa-provider", 21),
        ])
    );
    let v = scan_json(t.path());
    let rsa = findings(&v)
        .iter()
        .find(|f| f["rule"] == "csharp-rsa-create")
        .unwrap();
    assert_eq!(rsa["key_size"], 2048, "{rsa:#}");
    assert_clean("csharp/negative", "C#", ".cs");
}

/// `global using` in any `.cs` file and `<Using Include>` in a `.csproj` reach every C# file.
#[test]
fn csharp_global_usings_reach_every_file() {
    let t = fixture("csharp/global");
    assert_eq!(
        rules_found(t.path()),
        found(&[("csharp-rsa-create", 7), ("csharp-md5", 8)])
    );
    let t = fixture("csharp/csproj");
    assert_eq!(rules_found(t.path()), found(&[("csharp-md5", 5)]));
}

/// Every label under `dir` as (path relative to `dir`, line, rule): a trailing `// expect: <rule>`
/// or, in Python, `# expect: <rule>`; one line may name several rules, separated by commas.
fn labels(dir: &Path, base: &Path, out: &mut Vec<(String, u32, String)>) {
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            labels(&p, base, out);
            continue;
        }
        if !is_source(&p) {
            continue;
        }
        let rel = p
            .strip_prefix(base)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        for (i, l) in std::fs::read_to_string(&p).unwrap().lines().enumerate() {
            let tail = l
                .split_once("// expect: ")
                .or_else(|| l.split_once("# expect: "));
            for rule in tail.map_or("", |(_, r)| r).split(',') {
                if !rule.trim().is_empty() {
                    out.push((rel.clone(), i as u32 + 1, rule.trim().to_string()));
                }
            }
        }
    }
}

/// A corpus source file: not a stray `.DS_Store` or editor file.
fn is_source(p: &Path) -> bool {
    let ext = p.extension().and_then(|e| e.to_str());
    matches!(
        ext,
        Some("go" | "py" | "js" | "mjs" | "ts" | "rs" | "java" | "c" | "cpp" | "cs")
    )
}

/// Recall per language and in total; each row must stand in `docs/recall.md` as computed.
#[test]
fn recall_on_the_labelled_corpus() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let corpus = root.join("tests/fixtures/corpus");
    let (mut files_all, mut found_all, mut labelled_all, mut extra_all) = (0, 0, 0, 0);
    let mut rows = Vec::new();
    let row = |name: &str, dir: &str, files, found, labelled, extra| {
        let pct = 100.0 * found as f64 / labelled as f64;
        format!("| {name} | {dir} | {files} | {labelled} | {found} | {pct:.1}% | {extra} |")
    };
    for (lang, name) in [
        ("go", "Go"),
        ("python", "Python"),
        ("javascript", "JavaScript and TypeScript"),
        ("rust", "Rust"),
        ("java", "Java"),
        ("c", "C and C++"),
        ("csharp", "C#"),
    ] {
        let t = tempfile::tempdir().unwrap();
        copy_dir(&corpus.join(lang), t.path());
        let files = std::fs::read_dir(t.path())
            .unwrap()
            .filter(|e| is_source(&e.as_ref().unwrap().path()))
            .count();
        let mut want = Vec::new();
        labels(t.path(), t.path(), &mut want);
        want.sort();
        let v = scan_json(t.path());
        let key = |f: &Value| {
            (
                f["path"].as_str().unwrap().to_string(),
                f["line"].as_u64().unwrap() as u32,
                f["rule"].as_str().unwrap().to_string(),
            )
        };
        let got: Vec<_> = findings(&v).iter().map(key).collect();
        let misses: Vec<_> = want.iter().filter(|w| !got.contains(w)).collect();
        let found = want.len() - misses.len();
        for (p, l, r) in &misses {
            println!("  miss {lang}/{p}:{l} {r}");
        }
        let mut extra = 0;
        for f in findings(&v) {
            let (p, l, r) = key(f);
            if !want.contains(&(p.clone(), l, r.clone())) {
                println!("  unlabelled {lang}/{p}:{l} {r} ({})", f["kind"]);
                extra += 1;
            }
        }
        rows.push(row(
            name,
            &format!("`{lang}`"),
            files,
            found,
            want.len(),
            extra,
        ));
        files_all += files;
        found_all += found;
        labelled_all += want.len();
        extra_all += extra;
    }
    rows.push(row(
        "Total",
        "",
        files_all,
        found_all,
        labelled_all,
        extra_all,
    ));
    for r in &rows {
        println!("{r}");
    }
    // The table is the only place docs/recall.md gives the numbers: its rows must be exactly these.
    let doc = std::fs::read_to_string(root.join("docs/recall.md"))
        .expect("docs/recall.md is missing; write it with the rows printed above");
    let names: Vec<String> = rows
        .iter()
        .map(|r| r.split(" | ").next().unwrap().to_string())
        .collect();
    let published: Vec<&str> = doc
        .lines()
        .map(|l| l.trim_end_matches('\r'))
        .filter(|l| names.iter().any(|n| l.starts_with(&format!("{n} |"))))
        .collect();
    assert_eq!(
        published, rows,
        "the table in docs/recall.md differs from the computed rows"
    );
    let pct = 100.0 * found_all as f64 / labelled_all as f64;
    let total = format!("{found_all} of the {labelled_all} uses that its rules cover ({pct:.1}%)");
    let readme = std::fs::read_to_string(root.join("README.md")).unwrap();
    assert!(readme.contains(&total), "README.md does not say: {total}");
    assert!(pct >= 95.0, "recall {pct:.1}% is below 95%");
}

/// A file the parser reads only in part says why: syntax it does not read (findings after it are
/// still reported) or nesting past the depth limit.
#[test]
fn a_partly_parsed_file_says_why() {
    let t = tempfile::tempdir().unwrap();
    std::fs::write(
        t.path().join("macro.c"),
        "#include <openssl/evp.h>\nstatic int OPENSSL_UNUSED helper(void);\nconst EVP_MD *m(void) { return EVP_md5(); }\n",
    )
    .unwrap();
    std::fs::write(
        t.path().join("deep.c"),
        format!("int x = 1{};\n", "+1".repeat(20_000)),
    )
    .unwrap();
    let v = scan_json(t.path());
    assert!(
        findings(&v)
            .iter()
            .any(|f| f["rule"] == "c-md5" && f["path"] == "macro.c" && f["line"] == 3),
        "{:#}",
        v["findings"]
    );
    let notes = v["not_assessed"].as_array().unwrap();
    let paths = |prefix: &str| -> Vec<String> {
        notes
            .iter()
            .filter(|n| n["what"].as_str().unwrap().starts_with(prefix))
            .flat_map(|n| n["paths"].as_array().unwrap().clone())
            .map(|p| p.as_str().unwrap().to_string())
            .collect()
    };
    assert_eq!(paths("partly parsed (syntax"), ["macro.c"], "{notes:#?}");
    assert_eq!(
        paths("partly parsed (nested too deep)"),
        ["deep.c"],
        "{notes:#?}"
    );
    assert!(
        !v["not_assessed"]
            .to_string()
            .contains("the rest is not read"),
        "{notes:#?}"
    );
}
