//! The text screen: algorithm names in files without a parser and in string literals.
use crate::lang::SourceFacts;
use crate::model::{Evidence, Finding, Kind, PathClass};
use crate::ontology::{Algorithm, Ontology};
use crate::tree::is_binary;

/// Extra spellings and the ontology name each one stands for. A trailing `*` takes any letters
/// and digits after the word. `ecdsa-sha2-*` needs no entry: its `ecdsa` start is a word already.
const EXTRA_WORDS: &[(&str, &str)] = &[
    ("RS256", "RSA"),
    ("RS384", "RSA"),
    ("RS512", "RSA"),
    ("PS256", "RSA"),
    ("PS384", "RSA"),
    ("PS512", "RSA"),
    ("ES256", "ECDSA"),
    ("ES384", "ECDSA"),
    ("ES512", "ECDSA"),
    ("EdDSA", "Ed25519"),
    ("genrsa", "RSA"),
    ("ssh-rsa", "RSA"),
    ("ssh-dss", "DSA"),
    ("diffie-hellman", "DH"),
    ("ffdhe*", "DH"),
];

const MANIFESTS: &[&str] = &[
    "go.mod",
    "go.sum",
    "go.work",
    "Cargo.toml",
    "Cargo.lock",
    "package.json",
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "pyproject.toml",
    "poetry.lock",
    "uv.lock",
];

pub fn is_manifest_or_lock(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    MANIFESTS.contains(&name) || (name.starts_with("requirements") && name.ends_with(".txt"))
}

/// UTF-8 with or without a BOM, else Latin-1. `None` for a binary file.
pub fn decode(bytes: &[u8]) -> Option<String> {
    if is_binary(bytes) {
        return None;
    }
    let bytes = bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(bytes);
    Some(match std::str::from_utf8(bytes) {
        Ok(s) => s.to_string(),
        Err(_) => bytes.iter().map(|&b| b as char).collect(),
    })
}

pub fn screen_text(path: &str, text: &str, ont: &Ontology) -> Vec<Finding> {
    Words::new(ont, true).screen(path, text, 1, None)
}

/// The literals that no matched call claimed. `claimed` holds indexes into `facts.strings`.
pub fn screen_strings(
    path: &str,
    facts: &SourceFacts,
    claimed: &[usize],
    ont: &Ontology,
) -> Vec<Finding> {
    let words = Words::new(ont, true);
    let mut skip = vec![false; facts.strings.len()];
    for &i in claimed {
        if let Some(x) = skip.get_mut(i) {
            *x = true;
        }
    }
    let unclaimed = facts.strings.iter().zip(skip).filter(|(_, s)| !s);
    unclaimed
        .flat_map(|(s, _)| words.screen(path, &s.value, s.line, s.function.as_deref()))
        .collect()
}

/// Bare PQC signature family names (without a parameter set) whose `-DSA` tail would otherwise
/// match classical `DSA`. Consumed as one word with no finding.
const SKIP_WORDS: &[&str] = &["ML-DSA", "SLH-DSA", "HashML-DSA"];

#[derive(Default)]
struct Node {
    next: Vec<(char, usize)>,
    /// `Some(i)` = index into `Words::algorithms`, `None` = skip word; bool = ends in `*`.
    accept: Option<(Option<usize>, bool)>,
    /// For a `screen_exact_case` entry: the word as written, separators dropped.
    exact: Option<Vec<char>>,
}

/// A trie over the word list, with case and the separators `-` and `_` dropped.
pub(super) struct Words<'a> {
    algorithms: &'a [Algorithm],
    nodes: Vec<Node>,
}

fn is_sep(c: char) -> bool {
    c == '-' || c == '_'
}

impl<'a> Words<'a> {
    /// With `exact_case`, a `screen_exact_case` entry matches only as written: free text needs
    /// that, a value a structured reader already took as a setting does not.
    pub(super) fn new(ont: &'a Ontology, exact_case: bool) -> Self {
        let algorithms = ont.algorithms();
        let mut w = Words {
            algorithms,
            nodes: vec![Node::default()],
        };
        for (i, a) in algorithms.iter().enumerate() {
            for n in std::iter::once(&a.name).chain(&a.aliases) {
                let end = w.insert(n, Some(i));
                if exact_case && a.screen_exact_case {
                    w.nodes[end].exact = Some(n.chars().filter(|&c| !is_sep(c)).collect());
                }
            }
        }
        for (word, name) in EXTRA_WORDS {
            if let Some(i) = algorithms.iter().position(|a| a.name == *name) {
                w.insert(word, Some(i));
            }
        }
        for word in SKIP_WORDS {
            w.insert(word, None);
        }
        w
    }

    /// Returns the node where the word ends.
    fn insert(&mut self, word: &str, algorithm: Option<usize>) -> usize {
        let (word, star) = word.strip_suffix('*').map_or((word, false), |w| (w, true));
        let mut at = 0;
        for c in word.chars().filter(|&c| !is_sep(c)) {
            let c = c.to_ascii_lowercase();
            at = match self.nodes[at].next.iter().find(|(x, _)| *x == c) {
                Some(&(_, n)) => n,
                None => {
                    self.nodes.push(Node::default());
                    let n = self.nodes.len() - 1;
                    self.nodes[at].next.push((c, n));
                    n
                }
            };
        }
        self.nodes[at].accept = Some((algorithm, star));
        at
    }

    fn child(&self, node: usize, c: char) -> Option<usize> {
        let c = c.to_ascii_lowercase();
        self.nodes[node]
            .next
            .iter()
            .find(|(x, _)| *x == c)
            .map(|&(_, n)| n)
    }

    /// The longest word that starts at `i` and ends at a word edge: its end and algorithm.
    /// At most one separator may sit between two characters of a word, so the walk is short.
    fn longest_at(&self, c: &[char], i: usize) -> Option<(usize, Option<usize>)> {
        let (mut node, mut j, mut best) = (0, i, None);
        while j < c.len() {
            let k = if j > i && is_sep(c[j]) { j + 1 } else { j };
            let Some(n) = c.get(k).and_then(|&x| self.child(node, x)) else {
                break;
            };
            (node, j) = (n, k + 1);
            let as_written = |e: &Vec<char>| c[i..j].iter().filter(|&&x| !is_sep(x)).eq(e);
            if let Some((a, star)) = self.nodes[node].accept
                && self.nodes[node].exact.as_ref().is_none_or(as_written)
            {
                let end = if star {
                    j + c[j..].iter().take_while(|x| x.is_alphanumeric()).count()
                } else {
                    j
                };
                if end > j || !c.get(j).is_some_and(|x| x.is_alphanumeric()) {
                    best = Some((end, a));
                }
            }
        }
        best
    }

    /// One finding per word found. `first_line` is the line of the first character.
    pub(super) fn screen(
        &self,
        path: &str,
        text: &str,
        first_line: u32,
        function: Option<&str>,
    ) -> Vec<Finding> {
        let c: Vec<char> = text.chars().collect();
        let (mut out, mut line, mut i, mut at_line) = (vec![], first_line, 0, 0);
        while i < c.len() {
            let edge = i == 0 || !c[i - 1].is_alphanumeric();
            let Some((end, a)) = edge.then(|| self.longest_at(&c, i)).flatten() else {
                i += 1;
                continue;
            };
            line += line_breaks(&c[at_line..i]);
            at_line = i;
            if let Some(a) = a {
                out.extend(self.finding(&self.algorithms[a], path, line, function));
            }
            i = end;
        }
        out
    }

    /// `None` for a name that is neither legacy nor PQC.
    fn finding(
        &self,
        a: &Algorithm,
        path: &str,
        line: u32,
        function: Option<&str>,
    ) -> Option<Finding> {
        let kind = use_kind(a)?;
        Some(Finding {
            id: String::new(),
            kind,
            rule: format!("screen-{}", a.name),
            algorithm: Some(a.name.clone()),
            algorithms: vec![],
            primitive: a.primitive.clone(),
            key_size: None,
            category: a.category,
            capability: None,
            capability_source: None,
            long_lived: false,
            path: path.to_string(),
            line,
            function: function.map(str::to_string),
            matched: a.name.clone(),
            evidence: Evidence::Screened,
            path_class: PathClass::Product,
            asset: None,
            dimension: None,
            tier: None,
            stage: None,
            labels: vec![],
            observers: vec![],
        })
    }
}

/// Legacy, or PQC when it is asymmetric and not legacy; `None` for any other name.
pub(super) fn use_kind(a: &Algorithm) -> Option<Kind> {
    if a.quantum_vulnerable || a.weak {
        Some(Kind::LegacyUse)
    } else if a.is_asymmetric() {
        Some(Kind::PqcUse)
    } else {
        None
    }
}

/// Line ends in the slice; `\r\n` is one, and a lone `\r` is one.
fn line_breaks(c: &[char]) -> u32 {
    let n = c
        .iter()
        .enumerate()
        .filter(|&(k, &x)| x == '\n' || (x == '\r' && c.get(k + 1) != Some(&'\n')));
    n.count() as u32
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lang::extract;
    use crate::rules::{Lang, load_rules};
    use crate::scan::source::source_findings;

    fn screen(text: &str) -> Vec<Finding> {
        screen_text("a.yaml", text, &Ontology::embedded())
    }

    fn algs(text: &str) -> Vec<String> {
        screen(text)
            .into_iter()
            .filter_map(|f| f.algorithm)
            .collect()
    }

    #[test]
    fn ordinary_words_match_only_in_the_case_written() {
        assert!(algs("Liste des utilisateurs").is_empty());
        assert_eq!(
            algs("{\"title\": \"Liste des utilisateurs\"}"),
            Vec::<String>::new()
        );
        assert_eq!(algs("cipher: DES"), ["DES"]);
        assert!(algs("lms").is_empty());
        assert_eq!(algs("LMS"), ["LMS"]);
        assert!(algs("hss").is_empty());
        assert_eq!(algs("HSS"), ["HSS"]);
        // other names keep matching in any case
        assert_eq!(algs("rsa and Md5"), ["RSA", "MD5"]);
        // SSH names alias to the generic entry, so the text screen keeps its rule id
        assert_eq!(algs("KexAlgorithms ecdh-sha2-nistp256"), ["ECDH"]);
        assert_eq!(screen("ecdh-sha2-nistp256")[0].rule, "screen-ECDH");
        // a source rule is not the screen: it still reads the call
        use crate::lang::extract;
        use crate::rules::{Lang, load_rules};
        use crate::scan::source::source_findings;
        let ont = Ontology::embedded();
        let facts = extract(
            Lang::Go,
            b"package a\nimport \"crypto/des\"\nfunc f() { des.NewCipher(k) }\n",
        );
        let rules = load_rules(&[], &ont).unwrap();
        let r = source_findings("a.go", Lang::Go, &facts, &rules, &ont, &[]);
        assert!(
            r.findings
                .iter()
                .any(|f| f.algorithm.as_deref() == Some("DES")),
            "{:?}",
            r.findings
        );
    }
    fn names(f: &[Finding]) -> Vec<&str> {
        f.iter().map(|f| f.matched.as_str()).collect()
    }

    #[test]
    fn data_files() {
        let f = screen("cipher: aes-128-gcm\n");
        assert_eq!(names(&f), ["AES-128"]);
        assert_eq!((f[0].line, &f[0].kind), (1, &Kind::LegacyUse));
        assert_eq!(f[0].evidence, Evidence::Screened);
        assert_eq!(f[0].rule, "screen-AES-128");
        assert!(f[0].observers.is_empty()); // the design names no observer for a screened hit
        assert!(screen("cipher: aes-256-gcm").is_empty());
        assert!(screen("aes").is_empty()); // no size: the screen invents none
        for t in ["hash: sha256", "hash: sha3-256", "sha384"] {
            assert!(screen(t).is_empty(), "{t}");
        }
        for (t, n) in [
            ("md5", "MD5"),
            ("sha1", "SHA-1"),
            ("3des", "3DES"),
            ("rc4", "RC4"),
            ("aes-192-cbc", "AES-192"),
        ] {
            let f = screen(t);
            assert_eq!(names(&f), [n], "{t}");
            assert_eq!(f[0].kind, Kind::LegacyUse, "{t}");
        }
        let f = screen("kyber768 dilithium3");
        assert_eq!(names(&f), ["Kyber768", "Dilithium3"]); // pre-standard: still PQC
        assert!(f.iter().all(|f| f.kind == Kind::PqcUse));
        assert_eq!(names(&screen("alg: RS256")), ["RSA"]);
        assert_eq!(names(&screen("kex: mldsa65")), ["ML-DSA-65"]);
        assert!(screen("WIDTH = 3; padding = 4").is_empty());
        let f = screen("a\ngroups: X25519MLKEM768:X25519");
        assert_eq!(names(&f), ["X25519MLKEM768", "X25519"]);
        assert_eq!((&f[0].kind, &f[1].kind), (&Kind::PqcUse, &Kind::LegacyUse));
        assert_eq!((f[0].line, f[1].line), (2, 2));
        assert_eq!(f[0].category, Some(3));
    }

    #[test]
    fn extra_words() {
        for (text, name) in [
            ("openssl genrsa 2048", "RSA"),
            ("ssh-rsa AAAA", "RSA"),
            ("ssh-dss", "DSA"),
            ("ecdsa-sha2-nistp256", "ECDSA"),
            ("ES384", "ECDSA"),
            ("PS512", "RSA"),
            ("EdDSA", "Ed25519"),
            ("diffie-hellman-group14", "DH"),
            ("ffdhe2048", "DH"),
        ] {
            assert_eq!(names(&screen(text)), [name], "{text}");
        }
    }

    #[test]
    fn hash_spellings() {
        for t in ["sha1", "SHA-1", "sha_1", "md5", "MD5"] {
            assert_eq!(screen(t).len(), 1, "{t}");
        }
        assert_eq!(names(&screen("sha1 SHA-1 md5")), ["SHA-1", "SHA-1", "MD5"]);
        assert!(screen("sha12").is_empty());
    }

    #[test]
    fn a_release_candidate_tag_is_not_rc2() {
        for text in [
            "version: \"1.4.0-rc2\"",
            "image: foo:v2-rc2",
            "Install v1.0-rc2 first.",
        ] {
            assert!(algs(text).is_empty(), "{text}");
        }
        assert_eq!(algs("cipher: RC2"), ["RC2"]);
        // An RC2 cipher name in a literal no rule claimed is still screened.
        let ont = Ontology::embedded();
        let facts = extract(
            Lang::CSharp,
            b"class A { void f() { Use(\"RC2\"); Use(\"1.0-rc2\"); } }\n",
        );
        let f = screen_strings("a.cs", &facts, &[], &ont);
        let algs: Vec<_> = f.iter().filter_map(|f| f.algorithm.as_deref()).collect();
        assert_eq!(algs, ["RC2"], "{f:?}");
    }

    #[test]
    fn strings_in_parsed_files() {
        let ont = Ontology::embedded();
        let src =
            "package k\n// uses X25519MLKEM768\nfunc f() { exec.Command(\"openssl\", \"genrsa\") }";
        let facts = extract(Lang::Go, src.as_bytes());
        let f = screen_strings("a.go", &facts, &[], &ont);
        assert_eq!(names(&f), ["RSA"], "{f:?}");
        assert_eq!(f[0].function.as_deref(), Some("f"));
        assert_eq!((f[0].line, &f[0].evidence), (3, &Evidence::Screened));
        let all: Vec<usize> = (0..facts.strings.len()).collect();
        assert!(screen_strings("a.go", &facts, &all, &ont).is_empty());
        // A string that a matched call claimed is left to the source finding.
        let src = "const crypto = require('crypto');\ncrypto.createSign('RSA-SHA256');";
        let facts = extract(Lang::JavaScript, src.as_bytes());
        let rules = load_rules(&[], &ont).unwrap();
        let r = source_findings("a.js", Lang::JavaScript, &facts, &rules, &ont, &[]);
        assert!(!r.claimed_strings.is_empty());
        assert!(!screen_strings("a.js", &facts, &[], &ont).is_empty());
        assert!(screen_strings("a.js", &facts, &r.claimed_strings, &ont).is_empty());
    }

    #[test]
    fn manifests_and_locks_are_named() {
        for n in [
            "go.mod",
            "go.sum",
            "go.work",
            "Cargo.toml",
            "Cargo.lock",
            "package.json",
            "package-lock.json",
            "yarn.lock",
            "pnpm-lock.yaml",
            "requirements.txt",
            "requirements-dev.txt",
            "pyproject.toml",
            "poetry.lock",
            "uv.lock",
        ] {
            assert!(is_manifest_or_lock(n), "{n}");
            assert!(is_manifest_or_lock(&format!("sub/dir/{n}")), "{n}");
        }
        assert!(!is_manifest_or_lock("notes.txt"));
        assert!(!is_manifest_or_lock("dir/go.mod/readme"));
    }

    #[test]
    fn encodings() {
        let s = decode(b"\xef\xbb\xbfalg: md5\r\nx: sha1\r\n").unwrap();
        let f = screen(&s);
        assert_eq!(names(&f), ["MD5", "SHA-1"]);
        assert_eq!((f[0].line, f[1].line), (1, 2));
        assert_eq!(decode(b"caf\xe9 md5").as_deref(), Some("caf\u{e9} md5"));
        assert_eq!(decode(b"\x00\x01\x02"), None);
        assert_eq!(screen("a\rmd5\n\nmd5")[1].line, 4);
    }

    #[test]
    fn matched_text_is_the_canonical_name() {
        let f = screen("token = \"rs256-secret-value\"");
        assert_eq!(names(&f), ["RSA"]);
        assert_eq!(f[0].algorithm.as_deref(), Some("RSA"));
    }

    #[test]
    fn many_claimed_strings_stay_linear() {
        let ont = Ontology::embedded();
        let src = "const crypto = require('crypto');\n".to_string()
            + &"crypto.createHash('md5');\n".repeat(100_000);
        let facts = extract(Lang::JavaScript, src.as_bytes());
        let all: Vec<usize> = (0..facts.strings.len()).collect();
        assert!(all.len() >= 100_000);
        let t = std::time::Instant::now();
        assert!(screen_strings("a.js", &facts, &all, &ont).is_empty());
        assert!(t.elapsed().as_secs() < 5);
    }

    #[test]
    fn bare_pqc_dsa_family_names_do_not_match_classical_dsa() {
        assert!(screen("keywords: ml-dsa, slh-dsa, HashML-DSA").is_empty());
        assert_eq!(names(&screen("ML-DSA-65 and DSA")), ["ML-DSA-65", "DSA"]);
    }

    #[test]
    fn hostile_input_stays_linear_and_does_not_panic() {
        let t = std::time::Instant::now();
        for s in [
            "sha-".repeat(200_000),
            "-".repeat(1_000_000),
            "a-".repeat(500_000),
            format!("ffdhe{}", "1".repeat(1_000_000)),
            "é\u{0}\u{10ffff}sha".repeat(100_000),
        ] {
            screen(&s);
        }
        assert!(t.elapsed().as_secs() < 5);
    }
}
