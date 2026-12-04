//! C# extractor: one walk of the tree-sitter tree, `using` table built first.
//! A type brought by `using N;` keeps its written name; each candidate full name goes in
//! `Use::also`, in file order (Ruling 1).

use super::{Arg, MAX_DEPTH, SourceFacts, StrLit, UseKind, line, named, push_use};
use std::cell::Cell;
use std::collections::HashMap;
use tree_sitter::Node;

pub fn extract(source: &[u8]) -> SourceFacts {
    extract_with(source, &[])
}

/// As `extract`, with `globals` (the project's global usings) as `using` namespaces after the
/// file's own.
pub fn extract_with(source: &[u8], globals: &[String]) -> SourceFacts {
    let Some(tree) = super::parse(tree_sitter_c_sharp::LANGUAGE.into(), source) else {
        return SourceFacts {
            partial: true,
            ..Default::default()
        };
    };
    let root = tree.root_node();
    let mut ex = Ex {
        src: source,
        aliases: HashMap::new(),
        namespaces: vec![],
        statics: vec![],
        cls: None,
        too_deep: Cell::new(false),
        facts: SourceFacts {
            partial: root.has_error(),
            ..Default::default()
        },
    };
    ex.usings(root, 0);
    for g in globals {
        if !ex.namespaces.contains(g) {
            ex.namespaces.push(g.clone());
        }
    }
    ex.walk(root, &None, None, 0);
    ex.facts.too_deep = ex.too_deep.get();
    ex.facts.partial |= ex.facts.too_deep;
    ex.facts
}

/// Namespaces a project brings into every C# file: `global using N;` in a `.cs` file and
/// `<Using Include="N" />` in a `.csproj`. SDK implicit usings are not added: none of them is a
/// cryptography namespace.
// shortcut: plain namespaces read as text, not `global using static`, aliases or `Static`/`Alias`
// items; upgrade when a rule needs a type brought by one of those.
pub fn global_usings(path: &str, text: &str) -> Vec<String> {
    if path.ends_with(".csproj") {
        return text
            .split("<Using ")
            .skip(1)
            .filter_map(|item| {
                let item = &item[..item.find('>')?];
                if item.contains("Alias=") || item.contains("Static=\"true\"") {
                    return None;
                }
                let v = item.split_once("Include=\"")?.1.split_once('"')?.0;
                Some(v.trim().to_string())
            })
            .collect();
    }
    text.lines()
        .filter_map(|l| {
            let n = l.trim().strip_prefix("global using ")?.trim();
            let n = n.strip_suffix(';')?.trim();
            let n = n.strip_prefix("global::").unwrap_or(n);
            let plain = !n.is_empty() && !n.starts_with("static ") && !n.contains('=');
            plain.then(|| n.to_string())
        })
        .collect()
}

struct Ex<'a> {
    src: &'a [u8],
    /// `using A = N.T;`: A to N.T.
    aliases: HashMap<String, String>,
    /// Namespaces of `using N;`, in file order.
    namespaces: Vec<String>,
    /// Types of `using static N.T;`, in file order.
    statics: Vec<String>,
    /// The type whose body is being walked.
    cls: Option<String>,
    too_deep: Cell<bool>,
    facts: SourceFacts,
}

/// The last `k` dot-separated parts: what a reader writes.
fn tail(symbol: &str, k: usize) -> String {
    let parts: Vec<&str> = symbol.rsplitn(k + 1, '.').collect();
    let n = parts.len().min(k);
    parts[..n]
        .iter()
        .rev()
        .copied()
        .collect::<Vec<_>>()
        .join(".")
}

/// Parentheses are read through; iterative, so a deep stack of them costs no stack.
fn unwrap(mut n: Node) -> Node {
    while n.kind() == "parenthesized_expression" {
        match n.named_child(0) {
            Some(c) => n = c,
            None => break,
        }
    }
    n
}

fn is_type_name(s: &str) -> bool {
    s.starts_with(|c: char| c.is_ascii_uppercase())
}

fn is_string(n: Node) -> bool {
    matches!(n.kind(), "string_literal" | "verbatim_string_literal")
}

/// The expression of an `argument` node, without its `name:` label.
fn arg_value(a: Node) -> Option<Node> {
    let label = a.child_by_field_name("name");
    named(a).into_iter().rfind(|c| Some(*c) != label)
}

impl<'a> Ex<'a> {
    fn text(&self, n: Node) -> String {
        String::from_utf8_lossy(&self.src[n.byte_range()]).into_owned()
    }

    // shortcut: strips the quotes only, escapes stay as written; upgrade if a rule needs decoded text.
    fn str_value(&self, n: Node) -> String {
        let t = self.text(n);
        let t = t.strip_prefix('@').unwrap_or(&t);
        t.get(1..t.len().saturating_sub(1))
            .unwrap_or_default()
            .to_string()
    }

    /// (target, alias, static) of a using directive.
    fn using(&self, n: Node) -> (String, Option<String>, bool) {
        let alias = n.child_by_field_name("name");
        let target = named(n)
            .into_iter()
            .find(|c| Some(*c) != alias)
            .and_then(|c| self.dotted(c, 0))
            .unwrap_or_default();
        let is_static = (0..n.child_count())
            .filter_map(|i| n.child(i))
            .any(|c| c.kind() == "static");
        (target, alias.map(|a| self.text(a)), is_static)
    }

    /// The using table: directives at the top of the file, of (nested) namespace blocks and of
    /// `#if`/`#elif`/`#else` branches, every branch read.
    fn usings(&mut self, n: Node, d: u32) {
        if d > MAX_DEPTH {
            self.too_deep.set(true);
            return;
        }
        for c in named(n) {
            match c.kind() {
                "using_directive" => match self.using(c) {
                    (t, _, _) if t.is_empty() => {}
                    (t, Some(a), _) => {
                        self.aliases.insert(a, t);
                    }
                    (t, None, true) => self.statics.push(t),
                    (t, None, false) => {
                        if !self.namespaces.contains(&t) {
                            self.namespaces.push(t)
                        }
                    }
                },
                "namespace_declaration"
                | "declaration_list"
                | "preproc_if"
                | "preproc_elif"
                | "preproc_else" => self.usings(c, d + 1),
                _ => {}
            }
        }
    }

    /// A name written as `A.b.C` (identifiers, member accesses and qualified names), as written;
    /// `global::` is dropped.
    fn dotted(&self, n: Node, d: u32) -> Option<String> {
        if d > MAX_DEPTH {
            self.too_deep.set(true);
            return None;
        }
        match n.kind() {
            "identifier" => Some(self.text(n)),
            // `List<T>`: the name without its type arguments.
            "generic_name" => named(n)
                .into_iter()
                .find(|c| c.kind() == "identifier")
                .map(|c| self.text(c)),
            "alias_qualified_name" => {
                let alias = n.child_by_field_name("alias").map(|a| self.text(a));
                if alias.as_deref() != Some("global") {
                    return None;
                }
                self.dotted(n.child_by_field_name("name")?, d + 1)
            }
            "member_access_expression" | "qualified_name" => {
                let left = n
                    .child_by_field_name("expression")
                    .or_else(|| n.child_by_field_name("qualifier"))?;
                let left = self.dotted(left, d + 1)?;
                let right = self.dotted(n.child_by_field_name("name")?, d + 1)?;
                Some(format!("{left}.{right}"))
            }
            _ => None,
        }
    }

    /// A written name to (symbol, also): an aliased first part is replaced by its target; a type
    /// name takes one candidate per `using` namespace. `None` for a name that starts with a
    /// variable (a lower-case first part).
    fn resolve(&self, written: &str) -> Option<(String, Vec<String>)> {
        let (first, rest) = match written.split_once('.') {
            Some((f, r)) => (f, Some(r)),
            None => (written, None),
        };
        if let Some(full) = self.aliases.get(first) {
            let s = match rest {
                Some(r) => format!("{full}.{r}"),
                None => full.clone(),
            };
            return Some((s, vec![]));
        }
        is_type_name(first).then(|| {
            let also = self
                .namespaces
                .iter()
                .map(|ns| format!("{ns}.{written}"))
                .collect();
            (written.to_string(), also)
        })
    }

    fn arg(&self, n: Node, d: u32) -> Arg {
        if d > MAX_DEPTH {
            self.too_deep.set(true);
            return Arg::Other;
        }
        let n = unwrap(n);
        match n.kind() {
            "string_literal" | "verbatim_string_literal" => Arg::Str(self.str_value(n)),
            "integer_literal" => self
                .text(n)
                .trim_end_matches(['u', 'U', 'l', 'L'])
                .replace('_', "")
                .parse()
                .map_or(Arg::Other, Arg::Int),
            "prefix_unary_expression" if n.child(0).map(|o| o.kind()) == Some("-") => {
                match n.named_child(0).map(|o| self.arg(o, d + 1)) {
                    Some(Arg::Int(v)) => Arg::Int(-v),
                    _ => Arg::Other,
                }
            }
            // A constant as written (`MLKemAlgorithm.MLKem768`), or its alias target.
            "member_access_expression" | "qualified_name" => self
                .dotted(n, d)
                .and_then(|w| self.resolve(&w))
                .map_or(Arg::Other, |(s, _)| Arg::Name(s)),
            _ => Arg::Other,
        }
    }

    fn walk(&mut self, n: Node, func: &Option<String>, in_use: Option<usize>, d: u32) {
        if d > MAX_DEPTH {
            self.too_deep.set(true);
            return;
        }
        match n.kind() {
            "comment" => return,
            "using_directive" => {
                let (path, _, _) = self.using(n);
                let c = tail(&path, 2);
                push_use(&mut self.facts, UseKind::Import, path, c, n, func);
                return;
            }
            "class_declaration"
            | "struct_declaration"
            | "interface_declaration"
            | "record_declaration"
            | "enum_declaration" => {
                let name = n.child_by_field_name("name").map(|x| self.text(x));
                let outer = std::mem::replace(&mut self.cls, name);
                for c in named(n) {
                    self.walk(c, func, None, d + 1);
                }
                self.cls = outer;
                return;
            }
            "method_declaration" | "constructor_declaration" => {
                let name = n.child_by_field_name("name").map(|x| self.text(x));
                let f = match (&self.cls, name) {
                    (Some(c), Some(m)) => Some(format!("{c}.{m}")),
                    (None, m) => m,
                    (_, None) => func.clone(),
                };
                for c in named(n) {
                    self.walk(c, &f, None, d + 1);
                }
                return;
            }
            "string_literal" | "verbatim_string_literal" => {
                let value = self.str_value(n);
                self.facts.strings.push(StrLit {
                    value,
                    line: line(n),
                    function: func.clone(),
                    in_use,
                    span: n.byte_range(),
                });
                return;
            }
            // A member used as a value: `MLKemAlgorithm.MLKem768`, `HashAlgorithmName.SHA1`.
            "member_access_expression" => {
                if let Some((sym, also)) = self.dotted(n, d).and_then(|w| self.resolve(&w)) {
                    let c = tail(&sym, 2);
                    let i = push_use(&mut self.facts, UseKind::Ref, sym, c, n, func);
                    self.facts.uses[i].also = also;
                    return;
                }
            }
            "invocation_expression" | "object_creation_expression" => {
                return self.call(n, func, d);
            }
            _ => {}
        }
        for c in named(n) {
            self.walk(c, func, None, d + 1);
        }
    }

    fn call(&mut self, n: Node, func: &Option<String>, d: u32) {
        let mut walk_first: Vec<Node> = vec![];
        let (sym, also, canon) = if n.kind() == "object_creation_expression" {
            // `new T(...)`: the type, without its type arguments.
            let t = n.child_by_field_name("type");
            match t
                .and_then(|t| self.dotted(t, d))
                .and_then(|w| self.resolve(&w))
            {
                Some((s, a)) => {
                    let c = tail(&s, 1);
                    (s, a, c)
                }
                None => {
                    let w = t.map(|t| self.text(t)).unwrap_or_default();
                    (w.clone(), vec![], w)
                }
            }
        } else {
            let f = n.child_by_field_name("function");
            let member = f.filter(|f| f.kind() == "member_access_expression");
            let bare = f
                .filter(|f| matches!(f.kind(), "identifier" | "generic_name"))
                .and_then(|f| self.dotted(f, d));
            match (member, bare) {
                (Some(m), _) => {
                    let name = m
                        .child_by_field_name("name")
                        .and_then(|x| self.dotted(x, d))
                        .unwrap_or_default();
                    let object = m.child_by_field_name("expression");
                    match object
                        .and_then(|o| self.dotted(o, d + 1))
                        .and_then(|w| self.resolve(&w))
                    {
                        Some((s, a)) => {
                            let s = format!("{s}.{name}");
                            let a = a.into_iter().map(|x| format!("{x}.{name}")).collect();
                            let c = tail(&s, 2);
                            (s, a, c)
                        }
                        None => {
                            walk_first.extend(object);
                            let u = format!("?.{name}");
                            (u.clone(), vec![], u)
                        }
                    }
                }
                // A bare `m(...)`: a member of a `using static` type, or a method of this class.
                (None, Some(m)) => {
                    let a = self.statics.iter().map(|s| format!("{s}.{m}")).collect();
                    (m.clone(), a, m)
                }
                (None, None) => {
                    walk_first.extend(f);
                    ("?".into(), vec![], "?".into())
                }
            }
        };
        let idx = push_use(&mut self.facts, UseKind::Call, sym, canon, n, func);
        self.facts.uses[idx].also = also;
        let args: Vec<Node> = n
            .child_by_field_name("arguments")
            .map(named)
            .unwrap_or_default()
            .into_iter()
            .filter(|a| a.kind() == "argument")
            .filter_map(arg_value)
            .collect();
        self.facts.uses[idx].args = args.iter().map(|a| self.arg(*a, d + 1)).collect();
        for o in walk_first {
            self.walk(o, func, None, d + 1);
        }
        for a in args {
            let v = unwrap(a);
            let iu = is_string(v).then_some(idx);
            self.walk(v, func, iu, d + 1);
        }
        // An object initializer `new T { ... }`.
        if let Some(i) = n.child_by_field_name("initializer") {
            self.walk(i, func, None, d + 1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::*;
    use super::global_usings;

    const SRC: &str = r#"using System;
using System.Security.Cryptography;
using Alg = System.Security.Cryptography.MLKemAlgorithm;
using static System.Security.Cryptography.SHA1;

namespace App;

class Keys
{
    void Make()
    {
        var r = RSA.Create(2048);
        var k = MLKem.GenerateKey(Alg.MLKem768);
        var h = HashData(new byte[] { 1 });
        var p = new RSACryptoServiceProvider(1024);
        var s = System.Security.Cryptography.MD5.Create();
        Console.WriteLine("done");
    }
}
"#;

    fn facts() -> SourceFacts {
        extract(Lang::CSharp, SRC.as_bytes())
    }

    fn call(f: &SourceFacts, sym: &str) -> Use {
        f.uses
            .iter()
            .find(|u| u.kind == UseKind::Call && u.symbol == sym)
            .unwrap_or_else(|| panic!("no call {sym}: {:#?}", f.uses))
            .clone()
    }

    #[test]
    fn global_usings_are_read_from_cs_and_csproj() {
        let cs = "global using System;\nglobal using global::System.Security.Cryptography;\n\
                  global using static System.Math;\nglobal using H = System.Security.Cryptography.SHA1;\n\
                  using System.Text;\n";
        assert_eq!(
            global_usings("G.cs", cs),
            ["System", "System.Security.Cryptography"]
        );
        let proj = r#"<ItemGroup><Using Include="System.Security.Cryptography" />
            <Using Include="System.Math" Static="true" /><Using Include="X.Y" Alias="Z" />
            <Using Remove="System.Linq" /></ItemGroup>"#;
        assert_eq!(
            global_usings("A.csproj", proj),
            ["System.Security.Cryptography"]
        );
    }

    #[test]
    fn using_fills_also() {
        let f = facts();
        let u = call(&f, "RSA.Create");
        assert_eq!(
            u.also,
            [
                "System.RSA.Create",
                "System.Security.Cryptography.RSA.Create"
            ]
        );
        assert_eq!(u.args, [Arg::Int(2048)]);
        assert_eq!(u.function.as_deref(), Some("Keys.Make"));
        assert_eq!(u.canonical, "RSA.Create");
        assert_eq!(u.line, 12);
        assert!(
            f.uses
                .iter()
                .any(|u| u.kind == UseKind::Import && u.symbol == "System.Security.Cryptography")
        );
        // A name written in full is taken as it is.
        let md5 = call(&f, "System.Security.Cryptography.MD5.Create");
        assert_eq!(md5.canonical, "MD5.Create");
        // A string argument belongs to its call.
        let w = call(&f, "Console.WriteLine");
        let i = f.uses.iter().position(|x| x == &w).unwrap();
        assert!(
            f.strings
                .iter()
                .any(|s| s.value == "done" && s.in_use == Some(i))
        );
    }

    #[test]
    fn alias_resolves() {
        let f = facts();
        let u = call(&f, "MLKem.GenerateKey");
        assert_eq!(
            u.args,
            [Arg::Name(
                "System.Security.Cryptography.MLKemAlgorithm.MLKem768".into()
            )]
        );
        assert!(f.uses.iter().any(|u| u.kind == UseKind::Ref
            && u.symbol == "System.Security.Cryptography.MLKemAlgorithm.MLKem768"));
        // `using static` lets a bare call resolve to the type's member.
        let h = call(&f, "HashData");
        assert_eq!(h.also, ["System.Security.Cryptography.SHA1.HashData"]);
    }

    #[test]
    fn written_constant_is_a_name_argument() {
        let f = extract(
            Lang::CSharp,
            b"using System.Security.Cryptography;\nclass A { void f(MLKemAlgorithm a) { MLKem.GenerateKey(MLKemAlgorithm.MLKem768); MLKem.GenerateKey(a); } }\n",
        );
        let calls: Vec<&Use> = f
            .uses
            .iter()
            .filter(|u| u.symbol == "MLKem.GenerateKey")
            .collect();
        assert_eq!(calls[0].args, [Arg::Name("MLKemAlgorithm.MLKem768".into())]);
        assert_eq!(calls[1].args, [Arg::Other]);
    }

    #[test]
    fn usings_inside_preprocessor_branches_are_read() {
        let f = extract(
            Lang::CSharp,
            b"#if NET10_0\nusing System.Security.Cryptography;\n#elif X\nusing A.B;\n#else\nusing C.D;\n#endif\nnamespace N {\n#if Y\nusing E.F;\n#endif\nclass K { void f() { RSA.Create(); } } }\n",
        );
        assert_eq!(
            call(&f, "RSA.Create").also,
            [
                "System.Security.Cryptography.RSA.Create",
                "A.B.RSA.Create",
                "C.D.RSA.Create",
                "E.F.RSA.Create"
            ]
        );
    }

    #[test]
    fn new_object_is_a_call() {
        let f = facts();
        let u = call(&f, "RSACryptoServiceProvider");
        assert_eq!(u.args, [Arg::Int(1024)]);
        assert_eq!(
            u.also,
            [
                "System.RSACryptoServiceProvider",
                "System.Security.Cryptography.RSACryptoServiceProvider"
            ]
        );
        assert_eq!(u.canonical, "RSACryptoServiceProvider");
    }

    #[test]
    fn comments_give_nothing() {
        let src = format!(
            "{SRC}\n// RSA.Create(2048)\n/// <summary>MD5.Create()</summary>\n/* new RSACng() */\n"
        );
        let f = extract(Lang::CSharp, src.as_bytes());
        assert_eq!(f.uses, facts().uses);
        assert_eq!(f.strings, facts().strings);
    }

    #[test]
    fn a_syntax_error_does_not_lose_the_rest() {
        let src = format!("{SRC}\nclass B {{ void f( {{ \n");
        let f = extract(Lang::CSharp, src.as_bytes());
        assert!(f.partial);
        assert!(f.uses.iter().any(|u| u.symbol == "RSA.Create"));
        assert!(!facts().partial);
    }

    #[test]
    fn top_level_statements_parse() {
        let f = extract(
            Lang::CSharp,
            b"using System.Security.Cryptography;\nvar r = RSA.Create();\n",
        );
        assert!(!f.partial);
        assert_eq!(call(&f, "RSA.Create").function, None);
    }

    #[test]
    fn long_member_and_call_chains_stop_and_are_partial() {
        let dotted = format!("class A {{ object x = A{}; }}", ".b".repeat(20_000));
        assert!(extract(Lang::CSharp, dotted.as_bytes()).partial);
        let arg = format!("class A {{ void f() {{ g(A{}); }} }}", ".b".repeat(20_000));
        assert!(extract(Lang::CSharp, arg.as_bytes()).partial);
        let calls = format!("class A {{ void f() {{ a{}; }} }}", ".b()".repeat(20_000));
        assert!(extract(Lang::CSharp, calls.as_bytes()).partial);
        let news = format!("class A {{ object x = new A{}(); }}", ".B".repeat(20_000));
        assert!(extract(Lang::CSharp, news.as_bytes()).partial);
    }

    #[test]
    fn deep_nesting_stops_and_is_partial() {
        let src = format!(
            "class A {{ int x = {}1{}; }}",
            "(".repeat(100_000),
            ")".repeat(100_000)
        );
        assert!(extract(Lang::CSharp, src.as_bytes()).partial);
    }
}
