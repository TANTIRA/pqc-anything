//! Language-neutral facts read from source code. The rule matcher reads only these types.

use crate::rules::Lang;
use tree_sitter::{Language, Node, Parser, Tree};

pub mod c;
pub mod csharp;
pub mod go;
pub mod java;
pub mod javascript;
pub mod python;
pub mod rust;

/// Deeper nesting is not read: the walk stops and the facts are marked partial.
const MAX_DEPTH: u32 = 256;

#[expect(
    clippy::expect_used,
    reason = "the grammars are compiled in at the tree-sitter version this crate links; every language test sets one"
)]
fn parse(language: Language, source: &[u8]) -> Option<Tree> {
    let mut parser = Parser::new();
    parser
        .set_language(&language)
        .expect("the grammar matches the tree-sitter version");
    parser.parse(source, None)
}

fn named(n: Node) -> Vec<Node> {
    n.named_children(&mut n.walk()).collect()
}

fn line(n: Node) -> u32 {
    n.start_position().row as u32 + 1
}

/// Adds a use with no arguments yet; returns its index in `facts.uses`.
fn push_use(
    facts: &mut SourceFacts,
    kind: UseKind,
    symbol: String,
    canonical: String,
    n: Node,
    func: &Option<String>,
) -> usize {
    facts.uses.push(Use {
        kind,
        symbol,
        canonical,
        also: vec![],
        args: vec![],
        kwargs: vec![],
        function: func.clone(),
        line: line(n),
        span: n.byte_range(),
    });
    facts.uses.len() - 1
}

#[derive(Debug, Clone, PartialEq)]
pub enum Arg {
    Str(String),
    Int(i64),
    /// A resolved qualified name.
    Name(String),
    Obj(Vec<(String, Arg)>),
    List(Vec<Arg>),
    Other,
}

#[derive(Debug, Clone, PartialEq)]
pub enum UseKind {
    Import,
    Call,
    Ref,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Use {
    pub kind: UseKind,
    /// Alias-resolved: "crypto/rsa.GenerateKey", or "crypto/rsa" for an import.
    pub symbol: String,
    /// What a reader would write with no alias: "rsa.GenerateKey".
    pub canonical: String,
    /// Other names the use may stand for, tried in order after `symbol`: one per wildcard import
    /// that could have brought the written name ("javax.crypto.Cipher.getInstance").
    pub also: Vec<String>,
    pub args: Vec<Arg>,
    pub kwargs: Vec<(String, Arg)>,
    pub function: Option<String>,
    pub line: u32,
    /// Bytes of the call or reference.
    pub span: std::ops::Range<usize>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Field {
    /// For example "crypto/tls.Config.CurvePreferences".
    pub name: String,
    pub value: Arg,
    pub function: Option<String>,
    pub line: u32,
    /// The last line of the value, so a list over several lines is known.
    pub end_line: u32,
    /// Bytes of the value.
    pub span: std::ops::Range<usize>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct StrLit {
    pub value: String,
    pub line: u32,
    pub function: Option<String>,
    /// Index into `uses` when the literal is an argument of that call.
    pub in_use: Option<usize>,
    /// Bytes of the literal, quotes included.
    pub span: std::ops::Range<usize>,
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct SourceFacts {
    pub uses: Vec<Use>,
    pub fields: Vec<Field>,
    pub strings: Vec<StrLit>,
    pub directives: Vec<(String, u32)>,
    /// Every function name an extractor could put in `Use::function`, spelled the same way.
    pub functions: std::collections::BTreeSet<String>,
    /// Some of the file is not read: syntax the parser does not read, or nesting past `MAX_DEPTH`.
    pub partial: bool,
    /// The walk stopped at `MAX_DEPTH` somewhere; `partial` without it means a syntax the parser
    /// does not read (a macro, a syntax error).
    pub too_deep: bool,
}

pub fn lang_of(path: &str) -> Option<Lang> {
    Some(match path.rsplit_once('.')?.1 {
        "go" => Lang::Go,
        "py" => Lang::Python,
        "js" | "mjs" | "cjs" | "jsx" => Lang::JavaScript,
        "ts" | "tsx" => Lang::TypeScript,
        "rs" => Lang::Rust,
        "java" => Lang::Java,
        "c" | "h" => Lang::C,
        "cc" | "cpp" | "cxx" | "hpp" | "hh" | "hxx" => Lang::Cpp,
        "cs" => Lang::CSharp,
        _ => return None,
    })
}

/// The function names of a source file, or `None` when the file is not a language we read.
pub fn functions(path: &str, source: &[u8]) -> Option<std::collections::BTreeSet<String>> {
    let lang = lang_of(path)?;
    // shortcut: the Java, C, C++ and C# extractors do not list functions, so nothing in them is
    // read as moved; fill `functions` in those extractors to upgrade.
    if matches!(lang, Lang::Java | Lang::C | Lang::Cpp | Lang::CSharp) {
        return None;
    }
    Some(extract(lang, source).functions)
}

pub fn extract(lang: Lang, source: &[u8]) -> SourceFacts {
    match lang {
        Lang::Go => go::extract(source),
        Lang::Python => python::extract(source),
        Lang::JavaScript | Lang::TypeScript => javascript::extract(lang, source),
        Lang::Rust => rust::extract(source),
        Lang::Java => java::extract(source),
        Lang::C | Lang::Cpp => c::extract(lang, source),
        Lang::CSharp => csharp::extract(source),
    }
}

#[cfg(test)]
mod functions_tests {
    #[test]
    fn a_language_that_lists_no_functions_gives_none() {
        for path in ["A.java", "a.c", "a.cpp", "A.cs"] {
            assert_eq!(super::functions(path, b"void f() {}"), None, "{path}");
        }
    }
}

#[cfg(test)]
mod span_tests {
    use super::*;

    fn text<'a>(src: &'a str, r: &std::ops::Range<usize>) -> &'a str {
        &src[r.clone()]
    }

    #[test]
    fn go_spans_are_the_text_as_written() {
        let src = "package p\nimport (\n\t\"crypto/rsa\"\n\t\"crypto/tls\"\n)\nfunc f() {\n\tk, _ := rsa.GenerateKey(r, 2048)\n\t_ = &tls.Config{\n\t\tServerName: \"x.example\",\n\t\tCurvePreferences: []tls.CurveID{\n\t\t\ttls.X25519,\n\t\t\ttls.CurveP256,\n\t\t},\n\t}\n}\n";
        let f = extract(Lang::Go, src.as_bytes());
        let c = f
            .uses
            .iter()
            .find(|u| u.symbol == "crypto/rsa.GenerateKey")
            .unwrap();
        assert_eq!(text(src, &c.span), "rsa.GenerateKey(r, 2048)");
        let cp = f
            .fields
            .iter()
            .find(|x| x.name.ends_with("CurvePreferences"))
            .unwrap();
        let v = text(src, &cp.span);
        assert!(v.starts_with("[]tls.CurveID{") && v.ends_with('}'), "{v}");
        assert!(v.contains("tls.CurveP256,\n\t\t}"));
        let s = f.strings.iter().find(|s| s.value == "x.example").unwrap();
        assert_eq!(text(src, &s.span), "\"x.example\"");
    }

    #[test]
    fn javascript_option_literal_lies_inside_the_call() {
        for (lang, name) in [(Lang::JavaScript, "a.js"), (Lang::TypeScript, "a.ts")] {
            let src = "import https from 'https';\nconst s = https.createServer({\n  ecdhCurve: 'X25519:P-256',\n  key,\n});\n";
            let f = extract(lang, src.as_bytes());
            let c = f
                .uses
                .iter()
                .find(|u| u.symbol == "https.createServer")
                .expect(name);
            let lit = f
                .strings
                .iter()
                .find(|s| s.value == "X25519:P-256")
                .expect(name);
            assert_eq!(text(src, &lit.span), "'X25519:P-256'");
            assert!(
                c.span.start <= lit.span.start && lit.span.end <= c.span.end,
                "{name}"
            );
            assert!(text(src, &c.span).starts_with("https.createServer("));
        }
    }

    #[test]
    fn python_and_rust_spans() {
        let src = "import hashlib\nh = hashlib.md5(b\"x\")\ns = \"abc\"\n";
        let f = extract(Lang::Python, src.as_bytes());
        let c = f.uses.iter().find(|u| u.symbol == "hashlib.md5").unwrap();
        assert_eq!(text(src, &c.span), "hashlib.md5(b\"x\")");
        let s = f.strings.iter().find(|s| s.value == "abc").unwrap();
        assert_eq!(text(src, &s.span), "\"abc\"");
        let src = "fn f() {\n    let s = \"abc\";\n    let d = md5::compute(s);\n}\n";
        let f = extract(Lang::Rust, src.as_bytes());
        let s = f.strings.iter().find(|s| s.value == "abc").unwrap();
        assert_eq!(text(src, &s.span), "\"abc\"");
        assert!(f.uses.iter().all(|u| !text(src, &u.span).is_empty()));
    }
}
