//! Language-neutral facts read from source code. The rule matcher reads only these types.

use crate::rules::Lang;

pub mod go;
pub mod javascript;
pub mod python;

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
    pub args: Vec<Arg>,
    pub kwargs: Vec<(String, Arg)>,
    pub function: Option<String>,
    pub line: u32,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Field {
    /// For example "crypto/tls.Config.CurvePreferences".
    pub name: String,
    pub value: Arg,
    pub function: Option<String>,
    pub line: u32,
}

#[derive(Debug, Clone, PartialEq)]
pub struct StrLit {
    pub value: String,
    pub line: u32,
    pub function: Option<String>,
    /// Index into `uses` when the literal is an argument of that call.
    pub in_use: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct SourceFacts {
    pub uses: Vec<Use>,
    pub fields: Vec<Field>,
    pub strings: Vec<StrLit>,
    pub directives: Vec<(String, u32)>,
    pub partial: bool,
}

pub fn lang_of(path: &str) -> Option<Lang> {
    Some(match path.rsplit_once('.')?.1 {
        "go" => Lang::Go,
        "py" => Lang::Python,
        "js" | "mjs" | "cjs" | "jsx" => Lang::JavaScript,
        "ts" | "tsx" => Lang::TypeScript,
        "rs" => Lang::Rust,
        _ => return None,
    })
}

pub fn extract(lang: Lang, source: &[u8]) -> SourceFacts {
    match lang {
        Lang::Go => go::extract(source),
        Lang::Python => python::extract(source),
        Lang::JavaScript | Lang::TypeScript => javascript::extract(lang, source),
        // Task 9 adds the Rust extractor.
        _ => SourceFacts {
            partial: true,
            ..Default::default()
        },
    }
}
