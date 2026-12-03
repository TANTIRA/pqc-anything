//! The built-in `chooses_in` rule: algorithm names in YAML, JSON, TOML and `.env` files.
use crate::model::{Evidence, Finding};
use crate::ontology::Ontology;
use crate::scan::Outcome;
use crate::scan::screen::Words;
use serde_json::Value;

/// shortcut: values nested deeper than this are not read; raise it if a real file needs more.
pub(crate) const MAX_DEPTH: u32 = 64;

/// Each string value, with the name of the key it sits under, in file order.
fn leaves(v: &Value, key: &str, depth: u32, out: &mut Vec<(String, String)>) {
    if depth > MAX_DEPTH {
        return;
    }
    match v {
        Value::String(s) => out.push((key.to_string(), s.clone())),
        Value::Array(a) => a.iter().for_each(|x| leaves(x, key, depth + 1, out)),
        Value::Object(m) => m.iter().for_each(|(k, x)| leaves(x, k, depth + 1, out)),
        _ => {}
    }
}

/// serde_yaml_ng takes superlinear time on deep flow nesting (`[[[`, `{a: {a:`), so such a file
/// is refused before it is parsed. Brackets inside strings count too: the check is conservative.
pub(crate) fn too_deep(text: &str) -> bool {
    let mut depth: i64 = 0;
    text.chars().any(|c| {
        depth += match c {
            '[' | '{' => 1,
            ']' | '}' => -1,
            _ => 0,
        };
        depth > i64::from(MAX_DEPTH)
    })
}

/// `KEY=VALUE` lines; `#` starts a comment line, `export ` and matching quotes are dropped.
fn env_pairs(text: &str) -> Vec<(String, String)> {
    let lines = text.lines().map(str::trim).filter(|l| !l.starts_with('#'));
    let pairs = lines.filter_map(|l| l.strip_prefix("export ").unwrap_or(l).split_once('='));
    pairs
        .map(|(k, v)| {
            let v = v.trim();
            let unquoted = ['"', '\'']
                .iter()
                .find_map(|&q| v.strip_prefix(q)?.strip_suffix(q));
            (k.trim().to_string(), unquoted.unwrap_or(v).to_string())
        })
        .collect()
}

/// A file that does not parse gives no finding and one `unreadable` entry, so the caller can
/// list it as not assessed. Each algorithm name in a value is a finding whose function is its key.
pub fn chooses_in_findings(path: &str, text: &str, ont: &Ontology) -> Outcome {
    let name = path.rsplit('/').next().unwrap_or(path);
    let ext = name.rsplit_once('.').map_or("", |(_, e)| e);
    // The reason is a fixed text: a parser's message could quote the file.
    // A YAML stream is read document by document; the depth check covers all of them.
    let parsed: Result<Vec<Value>, &str> = match ext {
        "yaml" | "yml" if too_deep(text) => Err("nested too deep"),
        "yaml" | "yml" => serde_yaml_ng::Deserializer::from_str(text)
            .map(serde::Deserialize::deserialize)
            .collect::<Result<_, _>>()
            .map_err(|_| "not parsed"),
        "json" => serde_json::from_str(text)
            .map(|v| vec![v])
            .map_err(|_| "not parsed"),
        "toml" => toml::from_str(text)
            .map(|v| vec![v])
            .map_err(|_| "not parsed"),
        _ => Err("format not known"),
    };
    let mut pairs = vec![];
    if name.starts_with(".env") || ext == "env" {
        pairs = env_pairs(text);
    } else {
        match parsed {
            Ok(docs) => docs.iter().for_each(|v| leaves(v, "", 0, &mut pairs)),
            Err(why) => {
                return Outcome {
                    findings: vec![],
                    unreadable: vec![why.to_string()],
                };
            }
        }
    }
    let words = Words::new(ont, false);
    let (mut findings, mut cursor, mut line, mut searching) = (vec![], 0, 1, true);
    for (key, value) in pairs {
        // shortcut: the line is that of the value's next occurrence in the file; after a value
        // that is not found as written (it held an escape), later findings keep the last line.
        if searching {
            match text[cursor..].find(value.as_str()) {
                Some(at) => {
                    line += text[cursor..cursor + at].matches('\n').count() as u32;
                    cursor += at + value.len();
                }
                None => searching = false,
            }
        }
        let hits = words.screen(path, &value, line, Some(&key));
        findings.extend(hits.into_iter().map(|f| Finding {
            rule: "chooses-in".to_string(),
            evidence: Evidence::Config,
            ..f
        }));
    }
    Outcome {
        findings,
        unreadable: vec![],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Evidence, Finding, Kind};

    fn run(path: &str, text: &str) -> Vec<Finding> {
        let o = chooses_in_findings(path, text, &Ontology::embedded());
        assert!(o.unreadable.is_empty(), "{:?}", o.unreadable);
        o.findings
    }

    #[test]
    fn chooses_in_formats() {
        let f = run("c.yaml", "cipher: aes-128-gcm\n");
        assert_eq!(f.len(), 1, "{f:?}");
        assert_eq!(
            (&f[0].kind, f[0].algorithm.as_deref()),
            (&Kind::LegacyUse, Some("AES-128"))
        );
        assert_eq!(
            (f[0].evidence.clone(), f[0].function.as_deref()),
            (Evidence::Config, Some("cipher"))
        );
        assert_eq!(
            (f[0].rule.as_str(), f[0].matched.as_str()),
            ("chooses-in", "AES-128")
        );
        assert!(f[0].observers.is_empty()); // the design names no observer for a chosen name
        assert!(run("c.yml", "cipher: aes-256-gcm").is_empty());
        let f = run(".env.production", "# x\nexport CIPHER=\"AES-128-CBC\"\n");
        assert_eq!(f[0].algorithm.as_deref(), Some("AES-128"));
        assert_eq!((f[0].function.as_deref(), f[0].line), (Some("CIPHER"), 2));
        let f = run("c.json", "{\"kem\":\"ML-KEM-768\"}");
        assert_eq!((f.len(), &f[0].kind), (1, &Kind::PqcUse));
        let f = run("c.toml", "[jwt]\nsig = \"RS256\"\n");
        assert_eq!(
            (&f[0].kind, f[0].algorithm.as_deref()),
            (&Kind::LegacyUse, Some("RSA"))
        );
        assert_eq!((f[0].function.as_deref(), f[0].line), (Some("sig"), 2));
        let f = run(
            "c.yaml",
            "crypto:\n  data:\n    cipher: aes-128-gcm\n  token:\n    alg: [RS256]\n",
        );
        let keys: Vec<_> = f
            .iter()
            .map(|f| (f.function.as_deref().unwrap(), f.line))
            .collect();
        assert_eq!(keys, [("cipher", 3), ("alg", 5)]);
    }

    #[test]
    fn lower_case_des_names_des() {
        let f = run("c.yaml", "cipher: des-cbc\nlegacy: des-ede\n");
        let got: Vec<_> = f.iter().map(|f| f.algorithm.as_deref().unwrap()).collect();
        assert_eq!(got, ["DES", "DES"]);
    }

    #[test]
    fn every_yaml_document_is_read() {
        let f = run(
            "k8s/app.yaml",
            "kind: A\ncipher: aes-128-gcm\n---\nkind: B\nalg: RS256\n",
        );
        let got: Vec<_> = f
            .iter()
            .map(|f| (f.algorithm.as_deref().unwrap(), f.line))
            .collect();
        assert_eq!(got, [("AES-128", 2), ("RSA", 5)]);
        assert!(run("empty.yaml", "").is_empty());
        assert!(run("comments.yaml", "# nothing\n").is_empty());
        assert!(run("bare.yaml", "---\n").is_empty());
    }

    #[test]
    fn unparsable_files_are_unreadable_not_a_panic() {
        let o = Ontology::embedded();
        for (p, t) in [
            ("a.json", "{\"k\": md5"),
            ("a.yaml", "k: [md5"),
            ("a.toml", "k = md5"),
        ] {
            let r = chooses_in_findings(p, t, &o);
            assert!(r.findings.is_empty() && !r.unreadable.is_empty(), "{p}");
        }
        let t = std::time::Instant::now();
        for (p, t) in [
            ("a.json", "[".repeat(100_000)),
            ("a.yaml", "[".repeat(100_000)),
            ("a.yaml", "{a: ".repeat(20_000)),
            ("a.yaml", format!("[{}]", "a, ".repeat(30_000))),
            ("a.yaml", format!("{{{}}}", "a: md5, ".repeat(10_000))),
            ("a.yaml", (0..450).map(|i| format!("{}k:\n", " ".repeat(i))).collect()),
            ("a.yaml", "- md5\n".repeat(20_000)),
            ("a.yaml", "a: &a [md5,md5,md5,md5,md5,md5,md5,md5,md5]\nb: &b [*a,*a,*a,*a,*a,*a,*a,*a,*a]\nc: &c [*b,*b,*b,*b,*b,*b,*b,*b,*b]\nd: &d [*c,*c,*c,*c,*c,*c,*c,*c,*c]\ne: &e [*d,*d,*d,*d,*d,*d,*d,*d,*d]\nf: &f [*e,*e,*e,*e,*e,*e,*e,*e,*e]\ng: &g [*f,*f,*f,*f,*f,*f,*f,*f,*f]\nh: &h [*g,*g,*g,*g,*g,*g,*g,*g,*g]\ni: &i [*h,*h,*h,*h,*h,*h,*h,*h,*h]\n".to_string()),
            ("a.toml", format!("a = {}", "[".repeat(100_000))),
            ("a.json", format!("{}1{}", "[".repeat(100), "]".repeat(100))),
            (".env", "=\"'\n".repeat(20_000)),
            ("a.json", format!("[{}\"md5\"]", "\"x\\u0041md5\",".repeat(10_000))),
        ] {
            chooses_in_findings(p, &t, &o);
        }
        // Generous on purpose: it only has to catch a quadratic blow-up, not measure speed.
        assert!(t.elapsed().as_secs() < 5);
    }
}
